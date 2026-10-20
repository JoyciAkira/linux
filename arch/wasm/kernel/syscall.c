#include <linux/entry-common.h>
#include <linux/binfmts.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/syscalls.h>
#include <linux/uaccess.h>
#include <linux/sched/wake_q.h>
#include <linux/spinlock.h>
#include <asm/z1_futex.h>
#include <asm/globals.h>
#include <asm/process_events.h>
#include <asm/wasm_imports.h>

/* Bytes reserved below the park floor for each new syscall continuation. */
#define KWA_SYSCALL_STACK_HEADROOM 1024

#undef __SYSCALL
#define __SYSCALL(nr, sym) asmlinkage long sym(const struct pt_regs *regs);
#include <asm/unistd.h>

typedef asmlinkage long (*syscall_handler_t)(const struct pt_regs *regs);

#undef __SYSCALL
#define __SYSCALL(nr, sym) [nr] = (syscall_handler_t)sym,

syscall_handler_t syscall_table[__NR_syscalls] = {
	[0 ... __NR_syscalls - 1] = (syscall_handler_t)sys_ni_syscall,
#include <asm/unistd.h>
};

static void wasm_emit_wait4_reap_event(long ret, unsigned long stat_addr)
{
	u64 run_id_hi, run_id_lo;
	int status;

	/*
	 * wait4() returns the PID whose wait condition was consumed. Only emit
	 * an authoritative reap event when the caller supplied a status pointer
	 * and the raw Linux wait status can be read back successfully. A null
	 * or unreadable status pointer stays fail-closed: the host must not infer
	 * terminal status from shell conventions alone.
	 */
	if (ret <= 0 || !stat_addr)
		return;
	if (get_user(status, (int __user *)stat_addr))
		return;

	zn_get_run_id(&run_id_hi, &run_id_lo);
	wasm_kernel_process_event(
		ZN_EVENT_WAIT_REAP_COMMITTED,
		run_id_hi,
		run_id_lo,
		zn_get_next_event_seq(),
		(u32)ret,                    /* child PID returned by wait4 */
		0,                           /* tgid unavailable after reap */
		(u32)current->pid,           /* authoritative waiting parent */
		0,                           /* worker_id not assigned here */
		(u64)((u32)status & 0xffffU), /* raw Linux wait status */
		0,                           /* reserved */
		"<wait4-reap>",
		12
	);
}

static volatile long kwa_last_entry_nr;
static volatile unsigned long kwa_last_entry_a5;
static volatile unsigned int kwa_entry_count;
/* K2: kernel-authoritative task identity captured at syscall entry */
static volatile int kwa_last_pid;
static volatile int kwa_last_tgid;
static volatile unsigned int kwa_last_generation;
static unsigned int kwa_generation_counter;

__attribute__((export_name("kwa_get_last_entry_nr"))) long
wasm_kwa_get_last_entry_nr(void)
{
	return kwa_last_entry_nr;
}

__attribute__((export_name("kwa_get_last_entry_a5"))) unsigned long
wasm_kwa_get_last_entry_a5(void)
{
	return kwa_last_entry_a5;
}

__attribute__((export_name("kwa_get_entry_count"))) unsigned int
wasm_kwa_get_entry_count(void)
{
	return kwa_entry_count;
}
__attribute__((export_name("kwa_get_last_pid"))) int
wasm_kwa_get_last_pid(void)
{
	return kwa_last_pid;
}

__attribute__((export_name("kwa_get_last_tgid"))) int
wasm_kwa_get_last_tgid(void)
{
	return kwa_last_tgid;
}

__attribute__((export_name("kwa_get_last_generation"))) unsigned int
wasm_kwa_get_last_generation(void)
{
	return kwa_last_generation;
}

__attribute__((export_name("syscall"))) long
wasm_syscall(long nr, unsigned long arg0, unsigned long arg1,
	     unsigned long arg2, unsigned long arg3, unsigned long arg4,
	     unsigned long arg5)
{
	struct pt_regs *regs = current_pt_regs();
	long ret;

	/*
	 * KWA K1 witness: capture the complete broker ABI at the real Linux
	 * syscall entry, before Linux normalizes or dispatches the request.
	 * Getters below are diagnostic-only and do not participate in dispatch.
	 */
	kwa_last_entry_nr = nr;
	kwa_last_entry_a5 = arg5;
	kwa_entry_count++;
	/* K2: stamp real kernel task identity before any dispatch.
	 * During early boot or standalone probe, current may be NULL;
	 * fall back to init_task which is always valid and has pid=0/tgid=0.
	 * In normal operation, current points to the real executing task. */
	{
		struct task_struct *t = current ?: &init_task;
		kwa_last_pid = t->pid;
		kwa_last_tgid = t->tgid;
		kwa_last_generation = ++kwa_generation_counter;
	}

	regs->user_mode = 0;
	nr = syscall_enter_from_user_mode(regs, nr);

	if (nr < 0 || nr >= ARRAY_SIZE(syscall_table))
		return -ENOSYS;

	regs->syscall_nr = nr;
	regs->syscall_args[0] = arg0;
	regs->syscall_args[1] = arg1;
	regs->syscall_args[2] = arg2;
	regs->syscall_args[3] = arg3;
	regs->syscall_args[4] = arg4;
	regs->syscall_args[5] = arg5;

	ret = syscall_table[nr](regs);

/*
 * Observe wait4 only after Linux has returned from the real syscall path.
 * ret > 0 identifies the wait condition actually consumed; data0 is the
 * raw status Linux wrote to user memory. No event is emitted for WNOHANG
 * zero returns, errors, null status pointers, or failed status reads.
 */
	if (nr == __NR_wait4 && ret > 0)
		wasm_emit_wait4_reap_event(ret, arg1);

	syscall_exit_to_user_mode(regs);
	regs->user_mode = 1;

	return ret;
}

/* K5: inner syscall body. Called ONLY from the kwa_syscall_for_task
 * trampoline AFTER the task stack is adopted, so this entire C frame (and
 * the identity locals it carries) is allocated below the task's stack top —
 * never in a previous/parked task's stack region. */
static noinline long
kwa_syscall_inner(struct task_struct *task, struct thread_info *ti, long nr,
		  unsigned long arg0, unsigned long arg1, unsigned long arg2,
		  unsigned long arg3, unsigned long arg4, unsigned long arg5,
		  u32 dispatch_id)
{
	/* C-owned identity capture at actual entry (K2/K5A evidence). These
	 * locals live on the task's own kernel stack: immune to cross-task
	 * overwrites of the diagnostic kwa_get_last_* globals while this
	 * continuation parks inside a blocking clone/wait4. */
	int pid = task->pid;
	int tgid = task->tgid;
	u32 generation = ++kwa_generation_counter;
	long ret;

	set_current_cpu(atomic_read(&ti->running_cpu));
	set_current_task(task); /* publish: this task executes on cpu */

	ret = wasm_syscall(nr, arg0, arg1, arg2, arg3, arg4, arg5);

	/* Post-wait certification (event 10): a successful wait4 records the
	 * real reaped child; the matching second wait4's ECHILD arms the
	 * pending marker; ONLY a subsequent successful getpid (ret ==
	 * own pid) certifies PARENT_POST_WAIT_SYSCALL. Bare ECHILD never
	 * certifies anything. Flags are cleared after the emit. */
	if (nr == __NR_wait4) {
		if (ret > 0)
			ti->k5_reaped_child = (int)ret;
		else if (ret == -ECHILD && ti->k5_reaped_child != 0)
			ti->k5_flags |= K5_KF_POSTWAIT_PENDING;
	}
	if (nr == __NR_getpid && ret == (long)task->pid &&
	    (ti->k5_flags & K5_KF_POSTWAIT_PENDING)) {
		u64 run_id_hi, run_id_lo;

		zn_get_run_id(&run_id_hi, &run_id_lo);
		wasm_kernel_process_event(
			ZN_EVENT_PARENT_POST_WAIT_SYSCALL,
			run_id_hi,
			run_id_lo,
			zn_get_next_event_seq(),
			(u32)task->pid,        /* surviving waiter */
			(u32)task->tgid,
			task->real_parent ?
				(u32)task->real_parent->pid : 0,
			0,                     /* worker_id unused */
			(u64)ret,              /* data0: post-wait getpid */
			(u64)(u32)ti->k5_reaped_child, /* data1: reaped child */
			"<post-wait>",
			10
		);
		ti->k5_flags &= ~K5_KF_POSTWAIT_PENDING;
		ti->k5_reaped_child = 0;
	}

	/* Image replacement ONLY for an actual successful execve/execveat
	 * request carrying a fresh commit: the request itself exec'd (binfmt
	 * set the flag during THIS dispatch) and returned success. Any other
	 * syscall (e.g. an ordinary getpid) must never re-enter the image,
	 * even if a stale flag existed. */
	if (nr == __NR_execve || nr == __NR_execveat) {
		pr_info("K5-EXEC: nr=%ld ret=%ld flags=%lx\n", nr, ret, (unsigned long)ti->k5_flags);
	}
	if ((nr == __NR_execve || nr == __NR_execveat) && ret == 0 &&
	    (ti->k5_flags & K5_KF_EXEC_COMMITTED)) {
		/* Successful execve has no Linux return: wrap into the newly
		 * committed user image. No syscall_complete for this request —
		 * its slot stays claimed until finish_task cancels it. The
		 * new program inherits no post-wait state. */
		ti->k5_flags &= ~K5_KF_EXEC_COMMITTED;
		ti->k5_flags &= ~K5_KF_POSTWAIT_PENDING;
		ti->k5_reaped_child = 0;
		kwa_enter_user_image(task);
	}

	/* Completion identity comes from C locals stamped at entry, read after
	 * the actual return — never from the shared diagnostics globals. */
	wasm_kernel_syscall_complete(kwa_task_token(task), dispatch_id,
				     (u32)ret, pid, tgid, generation);
	return ret;
}

/* K5: per-task brokered syscall bridge. The host invokes this export via
 * WebAssembly.promising — one fresh continuation per broker request — so it
 * can park on the Linux scheduler (blocking clone/wait4) without occupying
 * the authority context.
 *
 * TRAMPOLINE DISCIPLINE: scalar locals only, no address-taken storage — the
 * compiler keeps them in wasm locals on THIS continuation's engine stack, so
 * nothing is pinned in the previous (parked) task's linear stack region while
 * we run or park. The stack is adopted BEFORE the noinline inner call, so the
 * inner body's whole C frame lands on the task's own kernel stack. */
__attribute__((export_name("kwa_syscall_for_task"))) long
kwa_syscall_for_task(u32 task_token, long nr, unsigned long arg0,
		     unsigned long arg1, unsigned long arg2,
		     unsigned long arg3, unsigned long arg4,
		     unsigned long arg5, u32 dispatch_id)
{
	struct task_struct *task;
	struct thread_info *ti;
	unsigned long old_floor, stack_top;
	long ret;

	task = kwa_task_validate_running(task_token, NULL);
	if (!task) {
		/* Fail closed and loud (also rejects unscheduled tasks:
		 * running_cpu < 0 is Linux-scheduler-owned, never claimed
		 * here). Return WITHOUT syscall_complete so the host cancels
		 * the claimed slot instead of binding a result. */
		pr_err("K5: kwa_syscall_for_task rejected token=%u nr=%ld\n",
		       task_token, nr);
		return -ENOSYS;
	}
	ti = task_thread_info(task);

	old_floor = ti->k5_park_floor;
	stack_top = old_floor - KWA_SYSCALL_STACK_HEADROOM;
	if (stack_top <
	    (unsigned long)task->stack + sizeof(struct pt_regs) + 512) {
		pr_emerg("K5: task %d kernel stack exhausted (floor=%lx)\n",
			 task->pid, ti->k5_park_floor);
		BUG();
	}
	ti->k5_park_floor = stack_top;
	set_stack_pointer((void *)stack_top);

	ret = kwa_syscall_inner(task, ti, nr, arg0, arg1, arg2, arg3, arg4,
				arg5, dispatch_id);

	/* Ordinary return: this continuation completed, its frames are dead —
	 * give the park floor back so sequential syscalls do not creep down
	 * the stack. Exec/exit never reach this line. */
	ti->k5_park_floor = old_floor;
	return ret;
}

SYSCALL_DEFINE1(set_thread_area, unsigned long, addr)
{
	struct thread_info *ti = task_thread_info(current);
	ti->tp_value = addr;
	return 0;
}

/* Z1-GABI (KWA-v2.1): real guest startup ABI. Compact, non-destructive read
 * of the exec-captured argv/envp block. Layout written to @buf:
 *   [0] argc   [4] envc
 *   [8..]      argv[] guest pointers (argc entries)
 *   [..]       envp[] guest pointers (envc entries)
 *   [..]       NUL-terminated argument/env strings
 * Returns argc on success; -EINVAL if the task has no args block;
 * -ENOBUFS if @len is smaller than the compact size (nothing written).
 * The kernel keeps ownership of the block (repeatable reads; fork
 * children inherit it). */
SYSCALL_DEFINE2(z1_get_args, void __user *, buf, size_t, len)
{
	struct wasm_process_args *args = current_thread_info()->args;
	size_t ptrs, strings, total, off;
	unsigned long *out;
	int i;

	if (!args)
		return -EINVAL;

	strings = 0;
	for (i = 0; i < args->argc; i++)
		strings += strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
	for (i = 0; i < args->envc; i++)
		strings += strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
	ptrs = (size_t)(args->argc + args->envc) * sizeof(unsigned long);
	total = 8 + ptrs + strings;
	if (len < total)
		return -ENOBUFS;

	out = kmalloc(total, GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	out[0] = (unsigned long)args->argc;
	out[1] = (unsigned long)args->envc;
	off = 8 + ptrs;
	for (i = 0; i < args->argc; i++) {
		size_t sl = strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
		out[2 + i] = (unsigned long)buf + off;
		off += sl;
	}
	for (i = 0; i < args->envc; i++) {
		size_t sl = strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
		out[2 + args->argc + i] = (unsigned long)buf + off;
		off += sl;
	}
	off = 8 + ptrs;
	for (i = 0; i < args->argc; i++) {
		size_t sl = strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
		memcpy((char *)out + off, args->argv[i], sl);
		off += sl;
	}
	for (i = 0; i < args->envc; i++) {
		size_t sl = strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
		memcpy((char *)out + off, args->envp[i], sl);
		off += sl;
	}

	if (copy_to_user(buf, out, total)) {
		kfree(out);
		return -EFAULT;
	}
	kfree(out);
	return args->argc;
}

/* Z1-GABI (KWA-v2.1): real TLS read. Returns the task's tp_value set via
 * set_thread_area; U32_MAX means "never set" (thread_info init sentinel). */
SYSCALL_DEFINE0(z1_get_thread_area)
{
	struct thread_info *ti = task_thread_info(current);
	return ti->tp_value;
}

__attribute__((export_name("get_thread_area"))) unsigned long
wasm_get_thread_area(void)
{
	struct thread_info *ti = task_thread_info(current);
	return ti->tp_value;
}

/* Z1-F11 (KWA-v2.1): Non-destructive argv/envp snapshot for host authority.
 * Unlike get_args(), this does NOT modify pointers or free the args block.
 * Writes compact layout [argc@0, envc@4, ptrs@8.., strings] to user buf.
 * Returns argc on success; -EINVAL if no args; -ENOBUFS if len too small.
 * Safe to call multiple times; kernel retains ownership of args block. */
SYSCALL_DEFINE2(z1_snapshot_args, void __user *, buf, size_t, len)
{
	struct wasm_process_args *args = current_thread_info()->args;
	size_t ptrs, strings, total, off;
	unsigned long *out;
	int i;

	if (!args)
		return -EINVAL;

	strings = 0;
	for (i = 0; i < args->argc; i++)
		strings += strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
	for (i = 0; i < args->envc; i++)
		strings += strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
	ptrs = (size_t)(args->argc + args->envc) * sizeof(unsigned long);
	total = 8 + ptrs + strings;
	if (len < total)
		return -ENOBUFS;

	out = kmalloc(total, GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	out[0] = (unsigned long)args->argc;
	out[1] = (unsigned long)args->envc;
	off = 8 + ptrs;
	for (i = 0; i < args->argc; i++) {
		size_t sl = strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
		out[2 + i] = (unsigned long)buf + off;
		off += sl;
	}
	for (i = 0; i < args->envc; i++) {
		size_t sl = strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
		out[2 + args->argc + i] = (unsigned long)buf + off;
		off += sl;
	}
	off = 8 + ptrs;
	for (i = 0; i < args->argc; i++) {
		size_t sl = strnlen(args->argv[i], MAX_ARG_STRLEN) + 1;
		memcpy((char *)out + off, args->argv[i], sl);
		off += sl;
	}
	for (i = 0; i < args->envc; i++) {
		size_t sl = strnlen(args->envp[i], MAX_ARG_STRLEN) + 1;
		memcpy((char *)out + off, args->envp[i], sl);
		off += sl;
	}

	if (copy_to_user(buf, out, total)) {
		kfree(out);
		return -EFAULT;
	}
	kfree(out);
	return args->argc;
}

/* Z1-F11-C4-D: no socket subsystem in the wasm kernel. Stubs return the
 * semantically correct errno (see asm/unistd.h override table) instead of
 * the generic -ENOSYS from sys_ni_syscall, which guest libc treats as a
 * fatal kernel-capability failure (musl a_crash → wasm unreachable). */
SYSCALL_DEFINE3(z1_socket_stub, int, family, int, type, int, protocol)
{
	return -EAFNOSUPPORT;
}

SYSCALL_DEFINE4(z1_socketpair_stub, int, family, int, type, int, protocol,
		int __user *, sv)
{
	return -EAFNOSUPPORT;
}

SYSCALL_DEFINE5(z1_sockfd_stub, int, fd, unsigned long, a1, unsigned long, a2,
		unsigned long, a3, unsigned long, a4)
{
	return -ENOTSOCK;
}

/* Z1-F11-C5 T2 candidate — PRIVATE-mm scoped futex WAIT/WAKE.
 *
 * A waiter owns its own queue node (on its suspended kernel syscall stack).
 * The waker ONLY unlinks the node and queues a task wakeup; it must not free
 * the node. The waiter unlinks itself on EVERY wakeup/interrupt/spurious
 * return before its stack can be reclaimed.
 *
 * The bucket lock covers the second user-value compare, enqueue, state
 * transition and wake/removal. The second read is fault-disabled: no kernel
 * page fault or sleep is allowed under the spinlock.
 *
 * Scope limits: no timeout/PI/requeue support. Both FUTEX_WAIT(0) and
 * FUTEX_WAIT_PRIVATE(128) currently use process-mm identity. This is enough
 * for same-mm CLONE_VM threads but DOES NOT implement general cross-process
 * shared futex backing identity. Do not claim shared futex parity or T2 PASS.
 */
struct z1_futex_q {
	struct task_struct *task;
	struct mm_struct *mm;
	u32 __user *uaddr;
	struct z1_futex_q *next;
	bool queued;
	bool woken;
};

#define Z1_FUTEX_BUCKETS 16
#define FUTEX_WAIT_OP 0
#define FUTEX_WAKE_OP 1
#define FUTEX_PRIVATE_FLAG 128

/* Z1-F11 three-view trace: when bit 30 is set in op, the timeout slot is
 * NOT a timeout — it carries ((blink_word << 32) | guest_rip) forwarded by
 * the blink broker for the blink/kernel/musl three-view comparison. The
 * syscall signature stays the upstream T2 DEFINE6. */
#define Z1_FUTEX_TRACE_BIT 30

static DEFINE_SPINLOCK(z1_futex_lock);
static struct z1_futex_q *z1_futex_buckets[Z1_FUTEX_BUCKETS];

static unsigned int z1_futex_bucket(struct mm_struct *mm, u32 __user *uaddr)
{
	unsigned long key = ((unsigned long)mm >> 4) ^
			    ((unsigned long)uaddr >> 2);
	return key & (Z1_FUTEX_BUCKETS - 1);
}

/* Wake Z1 waiters using the explicit mm of the exiting task.  In
 * mm_release(), current->mm is not an authoritative identity: the mm
 * argument is the identity of the address space being released.
 *
 * The wait queue, lock and wake_q lifetime are shared with z1_futex
 * FUTEX_WAKE; the native do_futex wake remains in kernel/fork.c.
 */
unsigned int z1_futex_wake_mm(struct mm_struct *mm, u32 __user *uaddr,
			      unsigned int nr_wake)
{
	struct z1_futex_q **pp;
	struct wake_q_head wake_q;
	unsigned long flags;
	unsigned int bucket, woken = 0;

	if (!mm || !uaddr || !nr_wake)
		return 0;

	bucket = z1_futex_bucket(mm, uaddr);
	wake_q_init(&wake_q);
	spin_lock_irqsave(&z1_futex_lock, flags);
	for (pp = &z1_futex_buckets[bucket]; *pp && woken < nr_wake;) {
		struct z1_futex_q *q = *pp;

		if (q->mm == mm && q->uaddr == uaddr) {
			*pp = q->next;
			q->next = NULL;
			q->queued = false;
			q->woken = true;
			wake_q_add(&wake_q, q->task);
			woken++;
		} else {
			pp = &q->next;
		}
	}
	spin_unlock_irqrestore(&z1_futex_lock, flags);
	wake_up_q(&wake_q);
	return woken;
}

SYSCALL_DEFINE6(z1_futex, u32 __user *, uaddr, int, op, u32, val,
		void __user *, timeout, u32 __user *, uaddr2, u32, val3)
{
	const int cmd = op & ~FUTEX_PRIVATE_FLAG;
	struct mm_struct *mm = current->mm;
	unsigned long flags;
	unsigned int bucket;
	/* Broker ABI (G6 diagnostic kernel lineage): the 4th operand slot is
	 * NOT a timeout — it carries ((blink_word << 32) | guest_rip) forwarded
	 * through the broker's 32-bit slot record for the three-view comparison.
	 * Timed waits are unsupported at T0 scope and stay fail-closed. */
	const u64 tw = (u64)(unsigned long)timeout;
	const u32 bword = (u32)(tw >> 32);
	const u64 grip = tw & 0xffffffffULL;

	op &= ~(1U << Z1_FUTEX_TRACE_BIT);

	/* Platform ABI note (deviation from strict upstream T2, documented in
	 * ledger): the broker syscall record reuses A0..A5 32-bit slots; only
	 * A0..A2 (uaddr/op/val) and A3 (rip carrier) are written for futex.
	 * A4/A5 hold stale values from unrelated syscalls — they are NOT
	 * meaningful operands, so they are ignored. Genuine PI/requeue/timeout
	 * semantics remain unsupported: unknown op commands still hit the
	 * final -ENOSYS below (op-level fail-closed). */
	if (!mm || !uaddr || ((unsigned long)uaddr & (sizeof(u32) - 1)))
		return -EINVAL;
	if (!access_ok(uaddr, sizeof(*uaddr)))
		return -EFAULT;

	bucket = z1_futex_bucket(mm, uaddr);
	if (cmd == FUTEX_WAIT_OP) {
		struct z1_futex_q q = {
			.task = current,
			.mm = mm,
			.uaddr = uaddr,
		};
		struct z1_futex_q **pp;
		unsigned long uncopied;
		u32 cur = 0;
		long result;

		/* First read may fault normally; reject invalid guest pointers. */
		if (raw_copy_from_user(&cur, uaddr, sizeof(cur)))
			return -EFAULT;
		if (cur != val) {
			/* K5 single-CPU fairness: this kernel has no timer
			 * preemption of CPU-bound guests. A waiter spinning on
			 * value-mismatch (musl join/lock retry loops) would
			 * starve every runnable sibling forever (run 8: the
			 * freshly cloned thread never ran). Voluntary
			 * schedule() on the mismatch path gives runnable tasks
			 * a slice; Linux semantics are preserved (-EAGAIN is
			 * still returned to the caller after the switch). */
			schedule();
			printk(KERN_INFO "Z1FUTEX WAIT-EAGAIN uaddr=%px op=%d val=%u cur=%u blink=%u rip=%llx pid=%d comm=%s mm=%px\n",
			       uaddr, op, val, cur, bword, grip,
			       current->pid, current->comm, current->mm);
			return -EAGAIN;
		}

		spin_lock_irqsave(&z1_futex_lock, flags);
		/* Recheck while holding the SAME lock WAKE must acquire.
		 * Neither an intervening wake nor a user memory page fault can
		 * create a check/enqueue gap. */
		pagefault_disable();
		uncopied = raw_copy_from_user(&cur, uaddr, sizeof(cur));
		pagefault_enable();
		if (uncopied) {
			spin_unlock_irqrestore(&z1_futex_lock, flags);
			return -EFAULT;
		}
		if (cur != val) {
			spin_unlock_irqrestore(&z1_futex_lock, flags);
			/* Same fairness argument as the first-check path above:
			 * lose the CPU once before reporting the mismatch. */
			schedule();
			printk(KERN_INFO "Z1FUTEX RECHECK-EAGAIN uaddr=%px op=%d val=%u cur=%u blink=%u rip=%llx pid=%d comm=%s mm=%px\n",
			       uaddr, op, val, cur, bword, grip,
			       current->pid, current->comm, current->mm);
			return -EAGAIN;
		}

		q.next = z1_futex_buckets[bucket];
		z1_futex_buckets[bucket] = &q;
		q.queued = true;
		set_current_state(TASK_INTERRUPTIBLE);
		spin_unlock_irqrestore(&z1_futex_lock, flags);

		schedule();

		/* The waiter, and ONLY the waiter, reclaims its stack object.
		 * A signal or spurious wake must leave no dangling queue node. */
		spin_lock_irqsave(&z1_futex_lock, flags);
		if (q.queued) {
			for (pp = &z1_futex_buckets[bucket]; *pp;
			     pp = &(*pp)->next) {
				if (*pp == &q) {
					*pp = q.next;
					break;
				}
			}
			q.queued = false;
		}
		result = q.woken ? 0 : signal_pending(current) ? -EINTR : 0;
		__set_current_state(TASK_RUNNING);
		spin_unlock_irqrestore(&z1_futex_lock, flags);
		return result;
	}
	if (cmd == FUTEX_WAKE_OP) {
		unsigned int woken_n = z1_futex_wake_mm(mm, uaddr, val);

		printk(KERN_INFO "Z1FUTEX WAKE uaddr=%px op=%d nwake=%u woken=%u blink=%u rip=%llx pid=%d comm=%s mm=%px\n",
		       uaddr, op, val, woken_n, bword, grip,
		       current->pid, current->comm, current->mm);
		return woken_n;
	}
	return -ENOSYS;
}
