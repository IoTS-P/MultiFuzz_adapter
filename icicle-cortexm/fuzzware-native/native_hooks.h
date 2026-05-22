#ifndef NATIVE_HOOKS_H
#define NATIVE_HOOKS_H

#include "unicorn.h"

extern short skip_interrupt;

#define DEBUG_TIMER_TIMEOUT 100

void do_exit(uc_engine * uc, uc_err err);
void force_crash(uc_engine *uc, uc_err error);

void reload_fuzz_consumption_timer(uc_engine *uc);

typedef struct AdapterConfig {
    uint64_t irq_addr;
    uint64_t adapter_addr;
    uint32_t min_len;
    uint32_t max_len;
} AdapterConfig;

uc_err init(uc_engine *uc, int p_do_print_exit_info, uint64_t fuzz_consumption_timeout, uint64_t p_instr_limit, uint32_t global_timer_scale);

uc_err irq_avail_hook_handler(uc_engine *uc, uint64_t address, uint32_t size, void *user_data);

uc_err mem_read(uc_engine *uc, uint64_t address, void *buf, size_t count);

void init_fuzz_input();

int avail_cnt(uint64_t address);
int get_current_partition();
int random_split_data_input();
int random_split_algorithm();
int temp_random_algorithm(int ceil, int threshold);

#endif
