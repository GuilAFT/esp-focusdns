#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "esp_err.h"

typedef enum {
  LISTS_PASS,     // not blocked, forward it
  LISTS_NULL,     // A/AAAA get 0.0.0.0 and ::, other types are forwarded
  LISTS_NULL_NX,  // A/AAAA get 0.0.0.0 and ::, other types get NODATA
  LISTS_NXDOMAIN, // NXDOMAIN for every type
} lists_match_t;

typedef struct {
  size_t always; // porn, bypass tools, DoH
  size_t focus;  // distractions
  time_t updated; // 0 if the lists were never downloaded
} lists_stats_t;

// Parses the lists built into the firmware and loads the downloaded ones
// from flash, if there are any.
esp_err_t lists_init(void);

// Downloads the lists once a week. Needs the network and the clock.
void lists_start_updates(void);

// name is lowercase, dot separated, without the trailing dot. Checks the
// name and every parent domain, the most specific match wins.
lists_match_t lists_check(const char *name, bool focus);

void lists_stats(lists_stats_t *out);
