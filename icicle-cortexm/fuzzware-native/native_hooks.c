/* Low level unicorn hooks for fuzzing */

/* Porting Considerations
- Memory handlers currently assume shared endianness between host and emulated target (uc_mem_write)
- ARM thumb instruction set
- System peripherals written for Cortex-M3
*/

#include "native_hooks.h"
#include "util.h"
#include "timer.h"
#include "core_peripherals/cortexm_nvic.h"
#include "interrupt_triggers.h"

#include "unicorn.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <time.h>

#include "wrapper.h" // Include the header where get_input_data_ptr is declared

#define CPUID_ADDR 0xE000ED00
#define NVIC_VTOR_NONE 0xffffffff

const int CPUID_CORTEX_M4=0x410fc240;
const int CPUID_CORTEX_M3=0x410fc230;



int *random_split = NULL;
size_t random_split_size = 0;
short skip_interrupt = 0;
uint8_t *fuzz = NULL;
long fuzz_size = 499;
uint64_t vtor_num = 0;
bool fuzz_input_init = false;

uint8_t fuzz_input[10000] = {0};



void init_fuzz_input() {
    if (fuzz_input_init) {
        return;
    }
    srand((unsigned int)time(NULL));
    for (int i = 0; i < 500; i++) {
        fuzz_input[i] = rand()%128;  // 为每个元素分配一个随机值
    }
    fuzz_input_init = true;
}


const uc_err mem_errors[] = {
    UC_ERR_READ_UNMAPPED,
    UC_ERR_READ_PROT,
    UC_ERR_READ_UNALIGNED,
    UC_ERR_WRITE_UNMAPPED,
    UC_ERR_WRITE_PROT,
    UC_ERR_WRITE_UNALIGNED,
    UC_ERR_FETCH_UNMAPPED,
    UC_ERR_FETCH_PROT,
    UC_ERR_FETCH_UNALIGNED,
};


void do_exit(uc_engine *uc, uc_err err) {
    if(uc->fw->config.do_print_exit_info) {
        fflush(stdout);
    }
    uc->emu_stop(uc->ctx, err);
}

void force_crash(uc_engine *uc, uc_err error) {
    do_exit(uc, error);
}

void reload_fuzz_consumption_timer(uc_engine* uc) {
    reload_timer(uc, uc->fw->fuzz_consumption_timer_id);
}

void fuzz_consumption_timeout_cb(uc_engine *uc, uint32_t id, void *user_data) {
    if(uc->fw->config.do_print_exit_info) {
        printf("Fuzzing input not consumed for %ld basic blocks, exiting\n",
            uc->fw->config.fuzz_consumption_timeout);
    }
    do_exit(uc, UC_ERR_NO_FUZZ_CONSUMPTION);
}

#ifdef DEBUG_INJECT_TIMER
void test_timeout_cb(uc_engine *uc, uint32_t id, void *user_data) {
    if(!is_discovery_child) {
        uint32_t pc;
        uc->reg_read(uc->ctx, UC_ARM_REG_PC, &pc);
        printf("Test timer triggered at pc 0x%08x\n", pc);
        fflush(NULL);
    }
}
#endif

void instr_limit_timeout_cb(uc_engine *uc, uint32_t id, void *user_data) {
    if(uc->fw->config.do_print_exit_info) {
        uint32_t pc;
        uc->reg_read(uc->ctx, UC_ARM_REG_PC, &pc);
        printf("Ran into instruction limit of %lu at 0x%08x - exiting\n",
            get_timer_reload_val(&uc->fw->timers, uc->fw->instr_limit_timer_id), pc);
    }
    do_exit(uc, UC_ERR_BLOCK_LIMIT);
}

uc_err init(uc_engine *uc, int p_do_print_exit_info, uint64_t p_fuzz_consumption_timeout, uint64_t p_instr_limit, uint32_t global_timer_scale) {
    // TODO: assumes shared endianness
    // uc->mem_write(uc->ctx, CPUID_ADDR, &CPUID_CORTEX_M4, sizeof(CPUID_CORTEX_M4));

    // Allocate memory for data managed by Fuzzware.
    struct FwContext *ctx = malloc(sizeof(struct FwContext));
    memset(ctx, 0, sizeof(struct FwContext));
    uc->fw = ctx;

    // Configure default timer state.
    ctx->config.timer_scale = global_timer_scale;
    ctx->timers.end_ind = 0;
    ctx->timers.num_inuse = 0;
    ctx->timers.cur_interval = MAX_RELOAD_VAL;
    ctx->timers.cur_countdown = MAX_RELOAD_VAL;
    ctx->timers.global_ticker = 0;

    ctx->config.do_print_exit_info = p_do_print_exit_info;

    // Add fuzz consumption timeout as timer
    ctx->config.fuzz_consumption_timeout = p_fuzz_consumption_timeout;
    ctx->fuzz_consumption_timer_id = add_timer(&uc->fw->timers, p_fuzz_consumption_timeout, fuzz_consumption_timeout_cb, NULL, TIMER_IRQ_NOT_USED);
    if(p_fuzz_consumption_timeout) {
        start_timer(uc, ctx->fuzz_consumption_timer_id);
    }

    #ifdef DEBUG_INJECT_TIMER
    // debug timer to debug precise timing consistencies
    start_timer(uc, add_timer(&uc->fw->timers, DEBUG_TIMER_TIMEOUT, test_timeout_cb, NULL, TIMER_IRQ_NOT_USED));
    #endif

    ctx->config.instr_limit = p_instr_limit;
    ctx->instr_limit_timer_id = add_timer(&uc->fw->timers, p_instr_limit, instr_limit_timeout_cb, NULL, TIMER_IRQ_NOT_USED);
    if(p_instr_limit) {
        start_timer(uc, ctx->instr_limit_timer_id);
    }

    return UC_ERR_OK;
}

int get_match_irq_num(uc_engine *uc, uint32_t irq_pc) {
  struct FwContext *ctx = uc->fw;
  int num_enabled = get_num_enabled(&ctx->nvic);
  int irq_num = 0;
  uint64_t irq_handler_memory_addr;
  for (int i = 1; i <= num_enabled; i++) {
    irq_num = nth_enabled_irq_num(&ctx->nvic, i);
    irq_handler_memory_addr = vtor_num + irq_num * 4;

    int irq_handler_memory_value;
    mem_read(uc->ctx, irq_handler_memory_addr, &irq_handler_memory_value,
                sizeof(irq_handler_memory_value));

    if (abs((int)(irq_handler_memory_value - irq_pc)) <= 4) {
      return irq_num;
    }
  }
  return 0;
}

uc_err irq_avail_hook_handler(uc_engine *uc, uint64_t address, uint32_t size, void *user_data) {
    struct FwContext *ctx = uc->fw;
    if (!ctx->has_adapter) {
        return UC_ERR_OK;
    }
    struct timeval tv;
    gettimeofday(&tv, NULL);
    vtor_num = *(uint64_t *)user_data;
    int irq_num = 0;
    static int interrupt_times = 0;
    if (ctx->adapter_config.irq_addr < 256) {
        irq_num = ctx->adapter_config.irq_addr;
    } 
    else{
        irq_num =
            (irq_num == 0) ? get_match_irq_num(uc, ctx->adapter_config.irq_addr) : irq_num;
    }
    skip_interrupt = irq_num;
    if (!interrupt_times) {
        // interrupt_times = get_current_partition(uc);
        srand((unsigned int)((tv.tv_sec ^ tv.tv_usec)));
        interrupt_times = temp_random_algorithm(ctx->adapter_config.max_len, ctx->adapter_config.min_len);
        return UC_ERR_OK;
    }
    nvic_set_pending(uc, irq_num, false);
    interrupt_times--;
    return UC_ERR_OK;
}



int temp_random_algorithm(int ceil, int threshold) {
    int seed = rand() % 128;
    int random_value = threshold + seed % (ceil - threshold);
    return random_value;
}



// 随机切片算法 
int get_current_partition(uc_engine *uc) {
  // Generate the latest random partition
  init_fuzz_input();
  struct FwContext *ctx = uc->fw;
  if(ctx->adapter_config.max_len == ctx->adapter_config.min_len){
    return ctx->adapter_config.max_len;
  }
  random_split_data_input(ctx);
  int partition = 0;
  if (random_split_size == 1) {
    partition = random_split[0];
  } else if (random_split_size > 1) {
    partition = (random_split[random_split_size - 1] -
                random_split[random_split_size - 2])%128;
  }
  return partition;
}

int random_split_data_input(struct FwContext *ctx) {
  if (random_split_size == 0) {
    random_split = malloc(sizeof(int));
    random_split[0] = 0;
    random_split_size = 1;
  }

  int index = random_split[random_split_size - 1];

  if (index >= fuzz_size) {
    index = index % fuzz_size;
  }
  if (ctx->adapter_config.max_len) {
    int threshold = 1;
    if (ctx->adapter_config.min_len != 0 && ctx->adapter_config.min_len > 1) {
      threshold = (ctx->adapter_config.min_len > 4) ? ctx->adapter_config.min_len : 4;
    }
    // Resize the random_split array to accommodate the new element
    random_split = realloc(random_split, (random_split_size + 1) * sizeof(int));
    random_split[random_split_size] =
        random_split_algorithm(index, ctx->adapter_config.max_len, threshold);
    random_split_size++;
  }
  return 0;
}

int random_split_algorithm(int index, int ceil, int threshold) {
  int remaining_sum = fuzz_size - random_split[random_split_size - 1];
  int seed = (int)fuzz_input[index];
  int start = threshold;
  int end = (remaining_sum < ceil) ? remaining_sum : ceil;

  if (start == end) {
    return remaining_sum + index;
  }

  int random_value = start + seed % (end - start);
  return (random_value + index);
}

