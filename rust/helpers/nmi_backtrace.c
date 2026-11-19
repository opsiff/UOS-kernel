// SPDX-License-Identifier: GPL-2.0

#include <asm/ptrace.h>
#include <linux/cpu.h>

__rust_helper bool rust_helper_regs_in_idle(struct pt_regs *regs)
{
	return cpu_in_idle(instruction_pointer(regs));
}

__rust_helper unsigned long rust_helper_instruction_pointer(struct pt_regs *regs)
{
	return instruction_pointer(regs);
}
