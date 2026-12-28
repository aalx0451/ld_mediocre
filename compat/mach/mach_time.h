#ifndef _MEDIOCRE_MACH_TIME_H
#define _MEDIOCRE_MACH_TIME_H

#include <stdint.h>
#include <mach/mach_types.h>

typedef struct mach_timebase_info {
    uint32_t numer;
    uint32_t denom;
} mach_timebase_info_data_t, *mach_timebase_info_t;

#ifdef __cplusplus
extern "C" {
#endif
kern_return_t mach_timebase_info(mach_timebase_info_t info);
#ifdef __cplusplus
}
#endif

#endif
