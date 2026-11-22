/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Intel TCO watchdog register definitions.
 *
 * Shared between the C driver (drivers/watchdog/iTCO_wdt.c) and the Rust
 * driver, so that both use a single definition of the register layout.
 */

#ifndef _ITCO_WDT_REGS_H_
#define _ITCO_WDT_REGS_H_

#include <linux/bits.h>

/* Register offsets relative to TCOBASE. */
#define TCO_RLD_OFF		0x00
#define TCO_V1_TMR_OFF		0x01
#define TCO_DAT_IN_OFF		0x02
#define TCO_DAT_OUT_OFF		0x03
#define TCO1_STS_OFF		0x04
#define TCO2_STS_OFF		0x06
#define TCO1_CNT_OFF		0x08
#define TCO2_CNT_OFF		0x0a
#define TCO_V2_TMR_OFF		0x12

/* NMI_NOW is bit 8 of TCO1_CNT. */
#define TCO_NMI_NOW		BIT(8)

/* NO_REBOOT bit in the GCS/PMC register, per TCO version. */
#define TCO_NO_REBOOT_BIT_V2	0x20
#define TCO_NO_REBOOT_BIT_V3	0x10
#define TCO_NO_REBOOT_BIT_V5	0x10
#define TCO_NO_REBOOT_BIT_DEF	0x02

/* TCO1_STS / TCO2_STS bits. */
#define TCO1_STS_TIMEOUT	BIT(3)
#define TCO2_STS_SECOND_TO	BIT(1)
#define TCO2_STS_BOOT		BIT(2)

/* TCO1_CNT bits. */
#define TCO1_CNT_NO_REBOOT	BIT(0)
#define TCO1_CNT_HALT		BIT(11)

/* SMI_EN: TCO_EN is bit 13, clearing it keeps the TCO from only raising SMI. */
#define TCO_SMI_EN_TCO_EN	BIT(13)

/* TCO v3 clears both status words at once. */
#define TCO1_STS_V3_CLEAR	0x20008

/* Timer value fields. */
#define TCO_TMR_V2_MASK		0x3ff
#define TCO_TMR_V2_KEEP		0xfc00
#define TCO_TMR_V1_MASK		0x3f
#define TCO_TMR_V1_KEEP		0xc0

#endif /* _ITCO_WDT_REGS_H_ */
