#ifndef _MEDIOCRE_MACH_TYPES_H
#define _MEDIOCRE_MACH_TYPES_H

#include <stddef.h>
#include <stdint.h>

typedef int boolean_t;
typedef int integer_t;
typedef unsigned int natural_t;
typedef int kern_return_t;
typedef uint32_t mach_port_t;
typedef uint32_t host_t;
typedef int host_flavor_t;
typedef integer_t* host_info_t;
typedef natural_t mach_msg_type_number_t;
typedef int vm_prot_t;
typedef uintptr_t vm_address_t;
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;

typedef struct vm_statistics_data {
    natural_t free_count;
    natural_t active_count;
    natural_t inactive_count;
    natural_t wire_count;
    natural_t zero_fill_count;
    natural_t reactivations;
    natural_t pageins;
    natural_t pageouts;
    natural_t faults;
    natural_t cow_faults;
    natural_t lookups;
    natural_t hits;
    natural_t purgeable_count;
    natural_t purges;
    natural_t speculative_count;
} vm_statistics_data_t;

#ifndef KERN_SUCCESS
#define KERN_SUCCESS 0
#endif

#ifndef HOST_VM_INFO
#define HOST_VM_INFO 2
#endif

#ifndef VM_PROT_NONE
#define VM_PROT_NONE    0x00
#define VM_PROT_READ    0x01
#define VM_PROT_WRITE   0x02
#define VM_PROT_EXECUTE 0x04
#endif

#endif
