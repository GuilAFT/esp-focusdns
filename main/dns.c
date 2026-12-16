#include "dns.h"

#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lists.h"
#include "lwip/sockets.h"
#include "schedule.h"

#define MAX_PENDING 150 // dnsmasq's dns-forward-max
#define PENDING_TIMEOUT_MS 5000
#define UDP_MAX 4096
#define TCP_MAX 65535
#define TCP_TIMEOUT_S 5
#define TCP_WORKERS 4
#define TCP_BACKLOG 32
#define EDNS_SIZE 1232

#define TYPE_A 1
#define TYPE_AAAA 28
#define TYPE_OPT 41
#define TYPE_ANY 255
#define CLASS_IN 1

#define FLAG_QR 0x8000
#define FLAG_AA 0x0400
#define FLAG_RA 0x0080
#define RCODE_NXDOMAIN 3

static const char *TAG = "dns";

static struct sockaddr_in upstream;
static QueueHandle_t tcp_conns;

typedef struct {
  char name[256]; // lowercase, no trailing dot
  uint16_t type, class;
  size_t end; // right after the question
  bool edns;
} query_t;

typedef struct {
  bool used;
  int sock; // the one it came in on, the answer goes back out of it
  uint16_t id, client_id;
  struct sockaddr_in client;
  TickType_t sent;
} pending_t;

static uint16_t get16(const uint8_t *p) { return p[0] << 8 | p[1]; }

static void put16(uint8_t *p, uint16_t v) {
  p[0] = v >> 8;
  p[1] = v;
}

static size_t skip_name(const uint8_t *msg, size_t len, size_t i) {
  while (i < len) {
    uint8_t l = msg[i];
    if ((l & 0xc0) == 0xc0)
      return i + 2;
    if (l == 0)
      return i + 1;
    i += l + 1;
  }
  return len + 1;
}

static bool parse_query(const uint8_t *msg, size_t len, query_t *q) {
  if (len < 12)
    return false;

  uint16_t flags = get16(msg + 2);
  if (flags & FLAG_QR || (flags >> 11 & 0xf) || get16(msg + 4) != 1)
    return false;

  size_t i = 12, n = 0;
  while (1) {
    if (i >= len)
      return false;
    uint8_t l = msg[i++];
    if (l == 0)
      break;
    if (l & 0xc0 || i + l > len || n + l + 1 >= sizeof(q->name))
      return false;
    if (n)
      q->name[n++] = '.';
    for (int k = 0; k < l; k++) {
      char c = msg[i + k];
      q->name[n++] = c >= 'A' && c <= 'Z' ? c - 'A' + 'a' : c;
    }
    i += l;
  }
  q->name[n] = 0;

  if (i + 4 > len)
    return false;
  q->type = get16(msg + i);
  q->class = get16(msg + i + 2);
  q->end = i + 4;

  // EDNS is an OPT record in the additional section
  q->edns = false;
  int before = get16(msg + 6) + get16(msg + 8);
  int total = before + get16(msg + 10);
  i = q->end;
  for (int r = 0; r < total; r++) {
    i = skip_name(msg, len, i);
    if (i + 10 > len)
      break;
    if (r >= before && get16(msg + i) == TYPE_OPT)
      q->edns = true;
    i += 10 + get16(msg + i + 8);
  }

  return true;
}

static size_t put_null(uint8_t *out, size_t p, uint16_t type) {
  uint16_t len = type == TYPE_A ? 4 : 16;
  put16(out + p, 0xc00c); // the name from the question
  put16(out + p + 2, type);
  put16(out + p + 4, CLASS_IN);
  memset(out + p + 6, 0, 4); // TTL 0
  put16(out + p + 10, len);
  memset(out + p + 12, 0, len);
  return p + 12 + len;
}

// Same bytes dnsmasq sends for address=/x/# and address=/x/: the question
// echoed as it came (case included), TTL 0, AA only when there are answers
// and an OPT with 1232 back when the query had one.
static size_t reply(const uint8_t *msg, const query_t *q, uint8_t *out,
                    int rcode, bool answers) {
  uint16_t flags = FLAG_QR | FLAG_RA | (get16(msg + 2) & 0x7910) | rcode;
  if (answers)
    flags |= FLAG_AA;

  int count = !answers ? 0 : q->type == TYPE_ANY ? 2 : 1;

  memcpy(out, msg, 2);
  put16(out + 2, flags);
  put16(out + 4, 1);
  put16(out + 6, count);
  put16(out + 8, 0);
  put16(out + 10, q->edns);
  memcpy(out + 12, msg + 12, q->end - 12);

  size_t p = q->end;
  if (answers && (q->type == TYPE_A || q->type == TYPE_ANY))
    p = put_null(out, p, TYPE_A);
  if (answers && (q->type == TYPE_AAAA || q->type == TYPE_ANY))
    p = put_null(out, p, TYPE_AAAA);

  if (q->edns) {
    out[p] = 0;
    put16(out + p + 1, TYPE_OPT);
    put16(out + p + 3, EDNS_SIZE);
    memset(out + p + 5, 0, 6);
    p += 11;
  }

  return p;
}

// Returns the length of a local answer written to out, or 0 if the query
// should go upstream. out needs 512 bytes.
static size_t answer(const uint8_t *msg, size_t len, uint8_t *out) {
  query_t q;
  if (!parse_query(msg, len, &q) || q.class != CLASS_IN)
    return 0;

  bool addr = q.type == TYPE_A || q.type == TYPE_AAAA || q.type == TYPE_ANY;

  switch (lists_check(q.name, schedule_focus())) {
  case LISTS_NULL:
    return addr ? reply(msg, &q, out, 0, true) : 0;
  case LISTS_NULL_NX:
    return reply(msg, &q, out, 0, addr);
  case LISTS_NXDOMAIN:
    return reply(msg, &q, out, RCODE_NXDOMAIN, false);
  default:
    return 0;
  }
}

static int listen_on(int type, int port) {
  int s = socket(AF_INET, type, 0);
  if (s < 0)
    return -1;

  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = htons(port),
      .sin_addr.s_addr = htonl(INADDR_ANY),
  };
  if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
      (type == SOCK_STREAM && listen(s, TCP_BACKLOG) < 0)) {
    ESP_LOGE(TAG, "can't listen on %d: errno %d", port, errno);
    close(s);
    return -1;
  }
  return s;
}

// Fills socks with the sockets for port 53 and the test port, if any.
static int listen_all(int type, int *socks) {
  int n = 0;
  socks[n++] = listen_on(type, 53);
#if CONFIG_FOCUSDNS_TEST_PORT
  socks[n++] = listen_on(type, CONFIG_FOCUSDNS_TEST_PORT);
#endif
  return n;
}

static void forward(int sock, int up, pending_t *pending, uint8_t *msg,
                    size_t len, const struct sockaddr_in *client) {
  pending_t *slot = NULL;
  for (int i = 0; i < MAX_PENDING; i++) {
    if (!pending[i].used) {
      slot = &pending[i];
      break;
    }
  }
  if (!slot) {
    ESP_LOGW(TAG, "too many queries in flight, dropping one");
    return;
  }

  uint16_t id;
  bool taken;
  do {
    id = esp_random();
    taken = false;
    for (int i = 0; i < MAX_PENDING; i++)
      taken |= pending[i].used && pending[i].id == id;
  } while (taken);

  *slot = (pending_t){
      .used = true,
      .sock = sock,
      .id = id,
      .client_id = get16(msg),
      .client = *client,
      .sent = xTaskGetTickCount(),
  };

  put16(msg, id);
  sendto(up, msg, len, 0, (struct sockaddr *)&upstream, sizeof(upstream));
}

static void from_upstream(int up, pending_t *pending, uint8_t *msg) {
  struct sockaddr_in from;
  socklen_t fromlen = sizeof(from);
  int n = recvfrom(up, msg, UDP_MAX, 0, (struct sockaddr *)&from, &fromlen);
  if (n < 12 || from.sin_addr.s_addr != upstream.sin_addr.s_addr ||
      from.sin_port != upstream.sin_port)
    return;

  uint16_t id = get16(msg);
  for (int i = 0; i < MAX_PENDING; i++) {
    pending_t *p = &pending[i];
    if (p->used && p->id == id) {
      put16(msg, p->client_id);
      sendto(p->sock, msg, n, 0, (struct sockaddr *)&p->client,
             sizeof(p->client));
      p->used = false;
      return;
    }
  }
}

static void udp_task(void *arg) {
  static pending_t pending[MAX_PENDING];
  uint8_t *msg = malloc(UDP_MAX);
  uint8_t out[512];

  int socks[2];
  int nsocks = listen_all(SOCK_DGRAM, socks);
  int up = socket(AF_INET, SOCK_DGRAM, 0);
  int maxfd = up;
  for (int i = 0; i < nsocks; i++)
    maxfd = socks[i] > maxfd ? socks[i] : maxfd;

  while (1) {
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(up, &fds);
    for (int i = 0; i < nsocks; i++)
      if (socks[i] >= 0)
        FD_SET(socks[i], &fds);

    struct timeval tv = {.tv_sec = 1};
    int ready = select(maxfd + 1, &fds, NULL, NULL, &tv);

    TickType_t now = xTaskGetTickCount();
    for (int i = 0; i < MAX_PENDING; i++)
      if (pending[i].used &&
          now - pending[i].sent > pdMS_TO_TICKS(PENDING_TIMEOUT_MS))
        pending[i].used = false;

    if (ready <= 0)
      continue;

    if (FD_ISSET(up, &fds))
      from_upstream(up, pending, msg);

    for (int i = 0; i < nsocks; i++) {
      if (socks[i] < 0 || !FD_ISSET(socks[i], &fds))
        continue;

      struct sockaddr_in client;
      socklen_t clientlen = sizeof(client);
      int n = recvfrom(socks[i], msg, UDP_MAX, 0, (struct sockaddr *)&client,
                       &clientlen);
      if (n < 12)
        continue;

      size_t r = answer(msg, n, out);
      if (r)
        sendto(socks[i], out, r, 0, (struct sockaddr *)&client, clientlen);
      else
        forward(socks[i], up, pending, msg, n, &client);
    }
  }
}

static bool recv_all(int s, uint8_t *buf, size_t len) {
  while (len) {
    int n = recv(s, buf, len, 0);
    if (n <= 0)
      return false;
    buf += n;
    len -= n;
  }
  return true;
}

static bool send_msg(int s, const uint8_t *msg, size_t len) {
  uint8_t hdr[2];
  put16(hdr, len);
  return send(s, hdr, 2, 0) == 2 && send(s, msg, len, 0) == (int)len;
}

static void set_timeouts(int s) {
  struct timeval tv = {.tv_sec = TCP_TIMEOUT_S};
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

// One query over a fresh TCP connection to upstream. Returns the answer's
// length, 0 on failure.
static size_t forward_tcp(const uint8_t *msg, size_t len, uint8_t *out) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  if (s < 0)
    return 0;
  set_timeouts(s);

  size_t n = 0;
  uint8_t hdr[2];
  if (connect(s, (struct sockaddr *)&upstream, sizeof(upstream)) == 0 &&
      send_msg(s, msg, len) && recv_all(s, hdr, 2) && get16(hdr) &&
      recv_all(s, out, get16(hdr)))
    n = get16(hdr);

  close(s);
  return n;
}

static void serve_tcp(int c, uint8_t *msg, uint8_t *resp) {
  uint8_t out[512];
  uint8_t hdr[2];
  set_timeouts(c);

  // clients may send several queries on the same connection
  while (recv_all(c, hdr, 2)) {
    size_t len = get16(hdr);
    if (!len || !recv_all(c, msg, len))
      return;

    size_t r = answer(msg, len, out);
    if (r) {
      if (!send_msg(c, out, r))
        return;
      continue;
    }

    size_t n = forward_tcp(msg, len, resp);
    if (!n || !send_msg(c, resp, n))
      return;
  }
}

// A forwarded query can sit on a slow upstream for seconds, so connections
// are served by a few workers instead of one after the other.
static void tcp_worker(void *arg) {
  uint8_t *msg = heap_caps_malloc(TCP_MAX, MALLOC_CAP_SPIRAM);
  uint8_t *resp = heap_caps_malloc(TCP_MAX, MALLOC_CAP_SPIRAM);
  int c;

  while (1) {
    xQueueReceive(tcp_conns, &c, portMAX_DELAY);
    serve_tcp(c, msg, resp);
    close(c);
  }
}

static void tcp_task(void *arg) {
  int socks[2];
  int nsocks = listen_all(SOCK_STREAM, socks);
  int maxfd = -1;
  for (int i = 0; i < nsocks; i++)
    maxfd = socks[i] > maxfd ? socks[i] : maxfd;

  while (1) {
    fd_set fds;
    FD_ZERO(&fds);
    for (int i = 0; i < nsocks; i++)
      if (socks[i] >= 0)
        FD_SET(socks[i], &fds);

    if (select(maxfd + 1, &fds, NULL, NULL, NULL) <= 0)
      continue;

    for (int i = 0; i < nsocks; i++) {
      if (socks[i] < 0 || !FD_ISSET(socks[i], &fds))
        continue;
      // Waits for a free worker before taking the next one, the rest stay in
      // the listen backlog instead of using up sockets.
      int c = accept(socks[i], NULL, NULL);
      if (c >= 0)
        xQueueSend(tcp_conns, &c, portMAX_DELAY);
    }
  }
}

void dns_start(esp_ip4_addr_t ip) {
  upstream = (struct sockaddr_in){
      .sin_family = AF_INET,
      .sin_port = htons(53),
      .sin_addr.s_addr = ip.addr,
  };

  xTaskCreate(udp_task, "dns_udp", 6144, NULL, 5, NULL);
  tcp_conns = xQueueCreate(TCP_WORKERS, sizeof(int));
  for (int i = 0; i < TCP_WORKERS; i++)
    xTaskCreate(tcp_worker, "dns_tcp_worker", 4096, NULL, 4, NULL);
  xTaskCreate(tcp_task, "dns_tcp", 3072, NULL, 4, NULL);
}
