#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/binfmts.h>
#include <linux/highmem.h>
#include <linux/mman.h>
#include <linux/personality.h>
#include <linux/ptrace.h>
#include <linux/syscalls.h>
#include <asm/process_events.h>
#include <asm/globals.h>

static int load_wasm_binary(struct linux_binprm *bprm);

static struct linux_binfmt wasm_format = {
	.module = THIS_MODULE,
	.load_binary = load_wasm_binary,
};

static int file_get_size(struct file *f, loff_t *size)
{
	struct kstat stat;
	int ret = vfs_getattr(&f->f_path, &stat, STATX_SIZE,
			      AT_STATX_SYNC_AS_STAT);
	if (ret)
		return ret;
	*size = stat.size;
	return 0;
}

static int copy_args(struct linux_binprm *bprm)
{
	struct wasm_process_args *args;
	int stop = bprm->p >> PAGE_SHIFT;
	int len = ((bprm->argc + bprm->envc + 2) * sizeof(char *)) +
		  (PAGE_SIZE * (MAX_ARG_PAGES - stop)) + (bprm->p & ~PAGE_MASK);
	char *data;
	int ret;

	args = kmalloc(sizeof(*args) + len, GFP_KERNEL);
	if (!args)
		return -ENOMEM;

	args->argc = bprm->argc;
	args->envc = bprm->envc;
	args->len = len;

	data = args->data + len;
	for (int index = MAX_ARG_PAGES - 1; index >= stop; index--) {
		unsigned int offset = index == stop ? bprm->p & ~PAGE_MASK : 0;
		char *src = kmap_local_page(bprm->page[index]) + offset;
		data -= PAGE_SIZE - offset;
		memcpy(data, src, PAGE_SIZE - offset);
		kunmap_local(src);
	}

	args->argv = (char **)(args->data);
	for (int i = 0; i < bprm->argc; i++) {
		len = strnlen(data, MAX_ARG_STRLEN);
		if (len == MAX_ARG_STRLEN && data[len] != '\0') {
			ret = -EINVAL;
			goto err;
		}
		args->argv[i] = data;
		data += len + 1;
	}
	args->argv[bprm->argc] = NULL;

	args->envp = args->argv + bprm->argc + 1;
	for (int i = 0; i < bprm->envc; i++) {
		len = strnlen(data, MAX_ARG_STRLEN);
		if (len == MAX_ARG_STRLEN && data[len] != '\0') {
			ret = -EINVAL;
			goto err;
		}
		args->envp[i] = data;
		data += len + 1;
	}
	args->envp[bprm->envc] = NULL;

	current_thread_info()->args = args;
	return 0;
err:
	kfree(args);
	return ret;
}

__attribute__((export_name("get_args_length"))) int get_args_length(void)
{
	struct wasm_process_args *args = current_thread_info()->args;
	return args ? sizeof(*args) + args->len : -EINVAL;
}

/* Z1-F11-S1: NON-destructive raw argv read for the host authority.
 * Unlike get_args() (kfree + NULL + pointer rebasing), this copies the
 * exec'd task's wasm_process_args block VERBATIM into the caller's buffer
 * (the reserved authority scratch region — flat-space memcpy, no
 * copy_to_user, no allocation, no sleeping). Safe to call synchronously
 * from JS while other continuations are parked: pure read, no kernel
 * stacks touched. Token-addressed so it never depends on `current`. */
__attribute__((export_name("z1_read_args_raw"))) int
z1_read_args_raw(u32 token, void *buf, int len)
{
	struct kwa_task_slot *slot = kwa_task_lookup(token);
	struct wasm_process_args *args;
	size_t total;

	if (!slot || !slot->task)
		return -EINVAL;
	args = task_thread_info(slot->task)->args;
	if (!args)
		return -EINVAL;
	total = sizeof(*args) + args->len;
	if (len < 0 || (size_t)len < total)
		return -ENOBUFS;
	memcpy(buf, args, total);
	return (int)total;
}

__attribute__((export_name("get_args"))) int get_args(void *buf)
{
	struct wasm_process_args *args = current_thread_info()->args;
	long offset = ((long)buf - (long)args);
	if (!args)
		return -EINVAL;

	for (int i = 0; i < args->argc; i++)
		args->argv[i] += offset;
	for (int i = 0; i < args->envc; i++)
		args->envp[i] += offset;

	args->argv += offset / sizeof(void *);
	args->envp += offset / sizeof(void *);

	if (copy_to_user(buf, args, sizeof(*args) + args->len))
		return -EFAULT;

	kfree(args);
	current_thread_info()->args = NULL;

	return 0;
}

static int load_wasm_binary(struct linux_binprm *bprm)
{
	int ret;
	u8 *code = NULL;
	loff_t filesize;

	if (strncmp(bprm->buf, "\0asm\1\0\0\0", 8))
		return -ENOEXEC;

	ret = file_get_size(bprm->file, &filesize);
	if (ret < 0)
		return ret;

	code = (char *)vm_mmap(bprm->file, 0, filesize, PROT_READ | PROT_WRITE,
			       MAP_PRIVATE, 0);
	if (IS_ERR(code)) {
		ret = PTR_ERR(code);
		goto err;
	}

	ret = wasm_user_compile(code, filesize);
	if (ret)
		goto err;

	ret = vm_munmap((uintptr_t)code, filesize);
	code = NULL;
	if (ret)
		goto err;

	ret = copy_args(bprm);
	if (ret)
		goto err;

	ret = begin_new_exec(bprm);
	if (ret)
		goto err;
	// point of no return starts here

	set_personality(PER_LINUX_32BIT);
	setup_new_exec(bprm);

	/* NO-MMU: mm_alloc() zeros mm struct → end_brk = 0 blocks sbrk heap growth.
	 * Lift ceiling to ULONG_MAX; actual backing is wasm memory.grow. */
	current->mm->context.end_brk = -1;

	set_binfmt(&wasm_format);

	finalize_exec(bprm);

	/* SR0.10 / Z1-GABI: Emit WASM_EXEC_COMMITTED after exec finalized.
	 * data0 = kernel-authorized image identity: a monotonically increasing
	 * per-boot exec sequence combined with the exec'd pid. The host derives
	 * TaskRecord.imageId from this field — syscall/dispatch generations are
	 * NEVER reused for it (z1-gabi-contract-v1.1 §3). */
	{
		static atomic_t z1_exec_seq = ATOMIC_INIT(0);
		u64 run_id_hi, run_id_lo;
		u32 seq = (u32)atomic_inc_return(&z1_exec_seq);
		zn_get_run_id(&run_id_hi, &run_id_lo);
		wasm_kernel_process_event(
			ZN_EVENT_WASM_EXEC_COMMITTED,
			run_id_hi,
			run_id_lo,
			zn_get_next_event_seq(),
			current->pid,
			current->tgid,
			current->parent->pid,
			0, /* worker_id: unused for exec event */
			((u64)seq << 32) | (u32)current->pid, /* data0: image identity */
			(u64)(uintptr_t)current_thread_info()->args, /* data1: args block ptr (Z1-F11-S1) */
			current->comm,
			strnlen(current->comm, sizeof(current->comm))
		);
	}

	/* K5: mark the point of no return. The brokered execve request gets NO
	 * syscall_complete — kwa_syscall_for_task sees this flag after the
	 * syscall "returns" and wraps the task into the newly committed user
	 * image instead; the original slot is cancelled by finish_task. */
	wasm_user_instantiate(true);
	current_thread_info()->k5_flags |= K5_KF_EXEC_COMMITTED;

	return 0;
err:
	if (!IS_ERR_OR_NULL(code))
		vm_munmap((uintptr_t)code, filesize);
	return ret;
}

static int __init init_wasm_binfmt(void)
{
	register_binfmt(&wasm_format);
	return 0;
}
core_initcall(init_wasm_binfmt);
