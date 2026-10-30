#include <asm/globals.h>
#include <asm/smp.h>
#include <asm/timex.h>
#include <asm/wasm_imports.h>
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

/* Diagnostic reader called only on the dedicated dump stack. No IRQ delivery. */
void z1_irq_snapshot(u32 *out)
{
	int cpu = get_current_cpu();
	u64 pending = 0;

	out[0] = (u32)cpu;
	out[1] = cpu >= 0 && cpu < NR_CPUS;
	out[2] = 0;
	if (out[1]) {
		out[2] = READ_ONCE(per_cpu(irqflags, cpu));
		pending = atomic64_read(per_cpu_ptr(&irq_pending, cpu));
	}
	out[3] = (u32)pending;
	out[4] = (u32)(pending >> 32);
}

void wasm_set_timer_deadline(u64 deadline_ns)
{
	wasm_kernel_set_timer_deadline(get_current_cpu(), deadline_ns);
}

void __cpuidle arch_cpu_idle(void)
{
	atomic64_t *pending = this_cpu_ptr(&irq_pending);
	struct kwa_exec_ctx ctx;

	/* The CPU clockevent arm is independent of idle. Its host expiry marks
	 * the real pending IRQ and kicks this condition-rechecking frame.
	 * Never clear a deadline here: an IRQ handler may already have rearmed it. */
	while (atomic64_read(pending) == 0)
		kwa_context_suspend(&ctx, KWA_YIELD_IDLE, 0,
				    kwa_task_token(get_current_task()));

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
	/* Z1-G03-DIAG: H1 discriminator. Log only the lock-holding case
	 * (caller already had IRQs off — e.g. __send_to_port under hp->lock +
	 * outvq_lock). Site 0x70 = park, data = deadline low32; 0x71 = resumed,
	 * data = parked ns low32. A stall whose LAST event on PID 1's token is
	 * 0x70 with no 0x71 is an observation bounded by the ring window and
	 * possible overwrite; proving host-lost resume requires correlating
	 * host-side state and ruling out buffer loss. */
	{
		int z1_held = arch_irqs_disabled_flags(flags);
		u64 z1_t0 = wasm_kernel_get_now_nsec();
		u64 z1_deadline = z1_t0 + 10 * 1000 * 1000;
		if (z1_held)
			z1_llog(5, 3, 0x70, kwa_task_token(get_current_task()),
				(u32)z1_deadline);
		// K5: bounded self-resume yield; the authority event loop breathes and
		// resumes this same task after the deadline.
		kwa_context_suspend(&ctx, KWA_YIELD_RELAX, z1_deadline,
				    kwa_task_token(get_current_task()));
		if (z1_held)
			z1_llog(5, 3, 0x71, kwa_task_token(get_current_task()),
				(u32)(wasm_kernel_get_now_nsec() - z1_t0));
	}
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
