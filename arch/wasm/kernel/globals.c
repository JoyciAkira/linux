#include <asm/smp.h>
#include <asm/page.h>
#include <asm/thread_info.h>
#include <asm/globals.h>
#include <asm/process_events.h>
#include <asm/wasm_imports.h>
#include <linux/cache.h>
#include <linux/sched.h>
#include <linux/screen_info.h>

unsigned long init_stack[THREAD_SIZE / sizeof(unsigned long)] = { 0 };
unsigned long empty_zero_page[PAGE_SIZE / sizeof(unsigned long)] = { 0 };
struct task_struct *current_tasks[NR_CPUS] = { 0 };

struct screen_info screen_info = {};

__asm__(".globaltype current_cpu, i32\ncurrent_cpu:\n"
	".globaltype current_task, i32\ncurrent_task:\n"
	".globaltype thread_done, i32\nthread_done:\n");

void set_current_cpu(int cpu)
{
	__asm__ volatile("local.get %0\n"
			 "global.set current_cpu" ::"r"(cpu));
}
int get_current_cpu(void)
{
	int cpu;
	__asm__ volatile("global.get current_cpu\n"
			 "local.set %0"
			 : "=r"(cpu));
	return cpu;
}

void set_current_task(struct task_struct *task)
{
	current_tasks[raw_smp_processor_id()] = task;
	__asm__ volatile("local.get %0\n"
			 "global.set current_task" ::"r"(task));
}

void kwa_set_current_task_raw(struct task_struct *task)
{
	__asm__ volatile("local.get %0\n"
			 "global.set current_task" ::"r"(task));
}

struct task_struct *get_current_task(void)
{
	struct task_struct *task;
	__asm__ volatile("global.get current_task\n"
			 "local.set %0"
			 : "=r"(task));
	return task;
}
struct task_struct *get_current_task_on(int cpu)
{
	return current_tasks[cpu];
}

void wasm_set_thread_done(int done)
{
	__asm__ volatile("local.get %0\n"
			 "global.set thread_done" ::"r"(done));
}
int wasm_get_thread_done(void)
{
	int done;
	__asm__ volatile("global.get thread_done\n"
			 "local.set %0"
			 : "=r"(done));
	return done;
}

/* ---- K5 context restore ---------------------------------------------- */

/* Kernel-authored volatile stack cookie: generated on the C stack before the
 * actual suspension, read back from the same volatile after the real resume.
 * Never copied through JS — this is the K5A proof primitive. */
#define KWA_COOKIE_MAGIC 0x4b57410000000000ULL /* "KWA\0..." */
static atomic64_t kwa_cookie_seq = ATOMIC64_INIT(0);

void kwa_ctx_save(struct kwa_exec_ctx *ctx)
{
	ctx->sp = get_stack_pointer();
	ctx->cpu = get_current_cpu();
	ctx->task = get_current_task();
	ctx->thread_done = wasm_get_thread_done();
}

void kwa_ctx_restore_raw(const struct kwa_exec_ctx *ctx)
{
	set_stack_pointer(ctx->sp);
	set_current_cpu(ctx->cpu);
	kwa_set_current_task_raw(ctx->task);
	wasm_set_thread_done(ctx->thread_done);
}

static void kwa_emit_ctx_event(u32 kind, u32 reason, unsigned long sp,
			       u64 cookie)
{
	struct task_struct *t = get_current_task();
	u64 run_id_hi, run_id_lo;

	/* Boot/idle (pid 0) suspensions stay event-silent so the decoder's
	 * strict pid>0 rule holds for every emitted kind, 1-12. */
	if (!t || t->pid <= 0)
		return;

	zn_get_run_id(&run_id_hi, &run_id_lo);
	wasm_kernel_process_event(
		kind, run_id_hi, run_id_lo, zn_get_next_event_seq(), (u32)t->pid,
		(u32)t->tgid,
		t->real_parent ? (u32)t->real_parent->pid : 0,
		reason, /* worker_id carries the yield reason */
		(u64)sp, cookie,
		kind == ZN_EVENT_CTX_SUSPEND ? "<ctx-suspend>" : "<ctx-resume>",
		kind == ZN_EVENT_CTX_SUSPEND ? 13 : 12);
}

u64 kwa_context_suspend(struct kwa_exec_ctx *ctx, u32 reason, u64 deadline_ns,
			u32 next_task)
{
	u64 expected_cookie;
	volatile u64 cookie;

	kwa_ctx_save(ctx);

	/* Owning stacks: every suspension of a stack-adopting task lowers its
	 * park floor, so later syscall continuations start strictly below all
	 * parked frames of the same task (THREAD_SIZE bounds total depth). */
	if (ctx->task) {
		struct thread_info *ti = task_thread_info(ctx->task);
		unsigned long sp = (unsigned long)ctx->sp;

		if (ti->k5_park_floor && sp < ti->k5_park_floor)
			ti->k5_park_floor = sp;
	}

	expected_cookie = KWA_COOKIE_MAGIC |
			  (u64)atomic64_inc_return(&kwa_cookie_seq);
	cookie = expected_cookie;
	kwa_emit_ctx_event(ZN_EVENT_CTX_SUSPEND, reason,
			   (unsigned long)ctx->sp, cookie);

	wasm_kernel_yield(reason, deadline_ns, kwa_task_token(ctx->task),
			  next_task);

	/* --- real resume: rebind globals FIRST, then validate the volatile ---
	 * The cookie mirrors expected_cookie on the C stack; if the JSPI
	 * round-trip did not actually preserve this continuation's stack, the
	 * volatile reads back wrong and we BUG after restoring globals. */
	kwa_ctx_restore_raw(ctx);
	if (cookie != expected_cookie) {
		pr_emerg("K5: stack cookie corrupted across resume (%llx != %llx)\n",
			 (u64)cookie, expected_cookie);
		BUG();
	}
	kwa_emit_ctx_event(ZN_EVENT_CTX_RESUME, reason,
			   (unsigned long)get_stack_pointer(), cookie);
	return cookie;
}

/* ---- K5 kernel task registry ------------------------------------------ */

static struct kwa_task_slot kwa_task_slots[KWA_TASK_SLOTS];

/* G03 diagnostic ABI v1: header[16], then count rows of 12 u32.
 * Header: magic,version,count,stride,current_token,current_pid,cpu,
 * irq_available,irqflags,pending_lo,pending_hi,words,capacity,0,current_pc,
 * current_registered. Rows: wire_token,task_ptr,pid,tgid,state,exit_state,
 * on_rq,on_cpu,running_cpu,preempt_count,thread_flags,k5_park_floor.
 * The registry already bounds live tasks to KWA_TASK_SLOTS; no RCU walk,
 * locks, allocation, host imports or suspension are needed here. */
static u32 z1_sched_buf[16 + KWA_TASK_SLOTS * 12];
static u32 z1_sched_stack[4096] __aligned(16);
void z1_irq_snapshot(u32 *out);

static noinline u32 z1_sched_dump_inner(void)
{
	struct task_struct *cur = get_current_task();
	unsigned int i, n = 0;
	u32 *b = z1_sched_buf;

	b[0] = 0x47335343;
	b[1] = 1;
	b[3] = 12;
	b[4] = kwa_task_token(cur);
	b[5] = U32_MAX;
	z1_irq_snapshot(&b[6]);
	b[12] = KWA_TASK_SLOTS;
	b[13] = b[14] = b[15] = 0;
	for (i = 0; i < KWA_TASK_SLOTS; i++) {
		struct kwa_task_slot *s = &kwa_task_slots[i];
		struct task_struct *t = READ_ONCE(s->task);
		struct thread_info *ti;
		u32 *r;

		if (!READ_ONCE(s->fn) || !t)
			continue;
		ti = task_thread_info(t);
		r = &b[16 + n++ * 12];
		r[0] = READ_ONCE(s->token);
		r[1] = kwa_task_token(t);
		r[2] = READ_ONCE(t->pid);
		r[3] = READ_ONCE(t->tgid);
		r[4] = READ_ONCE(t->__state);
		r[5] = READ_ONCE(t->exit_state);
		r[6] = READ_ONCE(t->on_rq);
#ifdef CONFIG_SMP
		r[7] = READ_ONCE(t->on_cpu);
#else
		r[7] = 0;
#endif
		r[8] = atomic_read(&ti->running_cpu);
		r[9] = READ_ONCE(ti->preempt_count);
		r[10] = READ_ONCE(ti->flags);
		r[11] = READ_ONCE(ti->k5_park_floor);
		if (t == cur) {
			b[5] = r[2];
			b[14] = r[9];
			b[15] = 1;
		}
	}
	b[2] = n;
	b[11] = 16 + n * 12;
	return (u32)(uintptr_t)b;
}

/* Scalar-only trampoline: never build a C frame on a parked task's stack.
 * Inner code cannot suspend; restore the exact incoming stack pointer. */
__attribute__((export_name("z1_sched_dump"))) u32 z1_sched_dump(void)
{
	void *saved_sp = get_stack_pointer();
	u32 result;

	set_stack_pointer(&z1_sched_stack[ARRAY_SIZE(z1_sched_stack)]);
	result = z1_sched_dump_inner();
	set_stack_pointer(saved_sp);
	return result;
}

static void *kwa_boot_sp;

struct kwa_task_slot *kwa_task_register(struct task_struct *task,
					int (*fn)(void *), void *fn_arg,
					u8 flags)
{
	struct kwa_task_slot *slot;

	for (slot = kwa_task_slots; slot < &kwa_task_slots[KWA_TASK_SLOTS];
	     slot++) {
		if (slot->token == 0 && slot->fn == NULL) {
			slot->token = kwa_task_token(task);
			slot->task = task;
			slot->fn = fn;
			slot->fn_arg = fn_arg;
			slot->flags = flags;
			return slot;
		}
	}
	pr_emerg("K5: task registry exhausted\n");
	BUG();
	return NULL;
}

struct kwa_task_slot *kwa_task_lookup(u32 token)
{
	struct kwa_task_slot *slot;

	/* token 0 is the boot slot (kwa_task_entry boot path); the brokered
	 * syscall bridge separately refuses it via kwa_task_validate_running.
	 * Alias: a slot also answers for its bound task's opaque pointer, so
	 * the cpu0 idle (boot slot, wire token 0) legitimately resolves when
	 * it announces self/next = &init_task. For every other slot the task
	 * pointer IS the token, so the alias clause is redundant-but-safe. */
	for (slot = kwa_task_slots; slot < &kwa_task_slots[KWA_TASK_SLOTS];
	     slot++) {
		if (!slot->fn)
			continue;
		if (slot->token == token)
			return slot;
		if (slot->task &&
		    (u32)(uintptr_t)slot->task == token)
			return slot;
	}
	return NULL;
}

struct kwa_task_slot *kwa_task_take(u32 token)
{
	struct kwa_task_slot *slot = kwa_task_lookup(token);

	if (slot && !(slot->flags & KWA_SF_STARTED)) {
		slot->flags |= KWA_SF_STARTED;
		return slot;
	}
	return NULL;
}

void kwa_task_retire(u32 token)
{
	struct kwa_task_slot *slot = kwa_task_lookup(token);

	if (slot) {
		memset(slot, 0, sizeof(*slot));
	}
}

struct task_struct *kwa_task_validate_running(u32 token, int *cpu_out)
{
	struct kwa_task_slot *slot;
	struct task_struct *task;
	struct thread_info *ti;
	int cpu;

	if (token == 0) /* boot continuation is never a syscall target */
		return NULL;
	slot = kwa_task_lookup(token);
	if (!slot || !(slot->flags & KWA_SF_STARTED))
		return NULL;
	task = slot->task;
	if (!task || READ_ONCE(task->exit_state) != 0 ||
	    (task->flags & PF_EXITING))
		return NULL;
	/* The boot slot's alias bound to init_task (pid 0) must never become a
	 * syscall target: idle is not a brokered task. */
	if (task->pid == 0)
		return NULL;

	/* CPU ownership is scheduler-owned: running_cpu is assigned by
	 * __switch_to at the handoff. An unscheduled task (< 0) is rejected —
	 * the C layer never manufactures ownership to make a broker request
	 * pass; a real user worker cannot issue a syscall for a task the
	 * scheduler has not given a cpu, so this is fail-closed. */
	ti = task_thread_info(task);
	cpu = atomic_read(&ti->running_cpu);
	if (cpu < 0)
		return NULL;
	if (cpu_out)
		*cpu_out = cpu;
	return task;
}

void kwa_boot_stack_capture(void)
{
	kwa_boot_sp = get_stack_pointer();
}

void *kwa_boot_stack_top(void)
{
	return kwa_boot_sp;
}

void kwa_boot_register(struct task_struct *idle_task, int (*fn)(void *))
{
	struct kwa_task_slot *slot = kwa_task_lookup(0);

	BUG_ON(slot); // boot registered exactly once
	slot = kwa_task_register(idle_task, fn, NULL, KWA_SF_AUTOSTART);
	/* Reserve wire token 0 for the boot slot while binding the cpu0 idle
	 * task: yields/resumes legitimately use the init_task opaque token,
	 * which kwa_task_lookup resolves back to this same slot. */
	slot->token = 0;
}
