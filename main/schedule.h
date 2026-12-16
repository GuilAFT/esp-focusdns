#pragma once

#include <stdbool.h>

// Sets the timezone to Italy and starts SNTP.
void schedule_init(void);

bool schedule_clock_ok(void);

// True from 02:00 to 18:00 Italian time, and while the clock isn't synced yet.
bool schedule_focus(void);
