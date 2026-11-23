/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_MODULE_H
#define _LINUX_MODULE_H

/* symbol_get/symbol_put, provided by the harness driver. */
void *symbol_get(void *sym);
void symbol_put(void *sym);

#endif
