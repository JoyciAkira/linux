#include <asm/globals.h>
#include <asm/smp.h>
#include <asm/timex.h>
#include <linux/cpu.h>
#include <linux/bitops.h>
#include <linux/hardirq.h>
#include <linux/init.h>
#include <linux/irq.h>
#include <linux/irqchip.h>
#include <linux/irqdomain.h>
#include <linux/processor.h>

static DEFINE_PER_CPU(unsigned long, irqflags);
static DEFINE_PER_CPU(atomic64_t, irq_pending);
static DEFINE_PER_CPU(u64, timer_deadline_ns);

void wasm_set_timer_deadline(u64 deadline_ns)
{
	__this_cpu_write(timer_deadline_ns, deadline_ns);
}

u64 wasm_get_timer_deadline(void)
{
	return __this_cpu_read(timer_deadline_ns);
}

void __cpuidle arch_cpu_idle(void)
{
	atomic64_t *pending = this_cpu_ptr(&irq_pending);
	u64 deadline = __this_cpu_read(timer_deadline_ns);
	struct kwa_exec_ctx ctx;
	u64 now;
	u64 timeout_ns;

	if (deadline == 0) {
		timeout_ns = 0; // indefinite
	} else {
		now = wasm_kernel_get_now_nsec();
		if ((s64)(deadline - now) <= 0) {
			__this_cpu_write(timer_deadline_ns, 0);
			atomic64_or(1 << TIMER_IRQ, pending);
			raw_local_irq_enable();
			return;
		}
		timeout_ns = deadline; // absolute deadline for yield
	}

	// K5: Cooperative yield. The host sets a timer for the absolute
	// deadline and — when it expires — MUST raise the kernel timer IRQ via
	// trigger_irq_for_cpu before resuming this continuation, so the expiry
	// becomes a real timer interrupt. Host resumes exactly this task.
	for (;;) {
		kwa_context_suspend(&ctx, KWA_YIELD_IDLE, timeout_ns,
				    kwa_task_token(get_current_task()));
		if (atomic64_read(pending) != 0)
			break;
		if (timeout_ns != 0 &&
		    (s64)(timeout_ns - wasm_kernel_get_now_nsec()) <= 0)
			break;
	}

	if (atomic64_read(pending) & (1 << TIMER_IRQ)) {
		__this_cpu_write(timer_deadline_ns, 0);
	}

	raw_local_irq_enable();
}

void z1_llog(u32 type, u32 lock_id, u32 site, u32 token, u32 data);

void cpu_relax(void)
{
	unsigned long flags;
	struct kwa_exec_ctx ctx;
	local_irq_save(flags);
	/* Z1-F11-C: yields with IRQs disabled (i.e. holding a spinlock or in
	 * IRQ context) park the holder — if the resume machinery ever loses
	 * this one, every waiter on the held lock hangs with it. Ring-buffer
	 * logging only: printk would recurse into the TTY path under study. */
	/* C3-A rev2: type-3 events removed from the ring — at ~100/s they
	 * wrapped the 256-entry buffer before any dump, drowning the lock
	 * events. Atomic-yield volume is already established (1003/71s). */
	(void)0;
	// K5: bounded self-resume yield; the authority event loop breathes and
	// resumes this same task after the deadline.
	// Z1-F11 T0: round-robin — name the NEXT registered task as successor so
	// a freshly cloned thread gets slices (run 31: the child got 11 slices
	// in 600s while the parent spun with nextTask=self).
	kwa_context_suspend(&ctx, KWA_YIELD_RELAX,
			    wasm_kernel_get_now_nsec() + 10 * 1000 * 1000,
			    kwa_task_next_runnable(kwa_task_token(get_current_task())));
	local_irq_restore(flags);
}

static void run_irq(irq_hw_number_t hwirq)
{
	static struct pt_regs dummy;
	unsigned long flags;
	struct pt_regs *old_regs = set_irq_regs((struct pt_regs *)&dummy);

	/* interrupt handlers need to run with interrupts disabled */
	local_irq_save(flags);
	irq_enter();
	generic_handle_domain_irq(NULL, hwirq);
	irq_exit();
	set_irq_regs(old_regs);
	local_irq_restore(flags);
}

unsigned long arch_local_save_flags(void)
{
	return __this_cpu_read(irqflags);
}

static void run_irqs(void)
{
	int irq;
	u64 pending = atomic64_xchg(this_cpu_ptr(&irq_pending), 0);

	for_each_irq_nr(irq)
		if (pending & (1 << irq))
			run_irq(irq);
}

__attribute__((export_name("trigger_irq_for_cpu"))) void
trigger_irq_for_cpu(unsigned int cpu, irq_hw_number_t irq)
{
	atomic64_t *pending = per_cpu_ptr(&irq_pending, cpu);

	atomic64_or(1 << irq, pending);

	__builtin_wasm_memory_atomic_notify((void *)&pending->counter,
					    /* at most, wake up: */ 1);
}

void arch_local_irq_restore(unsigned long flags)
{
	if (flags == ARCH_IRQ_ENABLED && !in_interrupt())
		run_irqs();
	__this_cpu_write(irqflags, flags);
}

static int wasm_irq_map(struct irq_domain *d, unsigned int irq,
			irq_hw_number_t hw)
{
	irq_set_chip_and_handler(irq, &dummy_irq_chip, handle_percpu_irq);

	return 0;
}

static const struct irq_domain_ops wasm_irq_ops = {
	.xlate = irq_domain_xlate_onecell,
	.map = wasm_irq_map,
};

void __init init_IRQ(void)
{
	struct irq_domain *root_domain;

	root_domain = irq_domain_add_linear(NULL, NR_IRQS, &wasm_irq_ops, NULL);
	if (!root_domain)
		panic("root irq domain not available\n");

	irq_set_default_host(root_domain);

#ifdef CONFIG_SMP
	irq_create_mapping(root_domain, IPI_IRQ);
	setup_smp_ipi();
#endif

	pr_info("IRQs enabled\n");
}

static DECLARE_BITMAP(irqalloc, NR_IRQS);
// TODO: wrap request_irq and free_irq instead expecting the caller to call these then them
int wasm_alloc_irq(void)
{
	for (int i = FIRST_EXT_IRQ; i < NR_IRQS; i++) {
		if (!test_and_set_bit(i, irqalloc))
			return irq_create_mapping(NULL, i);
	}
	return -ENOSPC;
}
void wasm_free_irq(int irq)
{
	WARN(!test_and_clear_bit(irq, irqalloc),
	     "irq %d not allocated. double free?\n", irq);
}
