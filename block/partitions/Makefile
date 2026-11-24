# SPDX-License-Identifier: GPL-2.0
#
# Makefile for the linux kernel.
#

obj-$(CONFIG_BLOCK) += core.o
obj-$(if $(CONFIG_ACORN_PARTITION_RUST),,$(CONFIG_ACORN_PARTITION)) += acorn.o
obj-$(CONFIG_ACORN_PARTITION_RUST) += acorn_rust.o acorn_rust_shim.o
obj-$(if $(CONFIG_AMIGA_PARTITION_RUST),,$(CONFIG_AMIGA_PARTITION)) += amiga.o
obj-$(CONFIG_AMIGA_PARTITION_RUST) += amiga_rust.o amiga_rust_shim.o
obj-$(if $(CONFIG_ATARI_PARTITION_RUST),,$(CONFIG_ATARI_PARTITION)) += atari.o
obj-$(CONFIG_ATARI_PARTITION_RUST) += atari_rust.o atari_rust_shim.o
obj-$(if $(CONFIG_AIX_PARTITION_RUST),,$(CONFIG_AIX_PARTITION)) += aix.o
obj-$(CONFIG_AIX_PARTITION_RUST) += aix_rust.o aix_rust_shim.o
obj-$(if $(CONFIG_CMDLINE_PARTITION_RUST),,$(CONFIG_CMDLINE_PARTITION)) += cmdline.o
obj-$(CONFIG_CMDLINE_PARTITION_RUST) += cmdline_rust.o cmdline_rust_shim.o
obj-$(if $(CONFIG_MAC_PARTITION_RUST),,$(CONFIG_MAC_PARTITION)) += mac.o
obj-$(CONFIG_MAC_PARTITION_RUST) += mac_rust.o mac_rust_shim.o
obj-$(if $(CONFIG_LDM_PARTITION_RUST),,$(CONFIG_LDM_PARTITION)) += ldm.o
obj-$(CONFIG_LDM_PARTITION_RUST) += ldm_rust.o ldm_rust_shim.o
obj-$(CONFIG_MSDOS_PARTITION) += msdos.o
obj-$(CONFIG_MSDOS_PARTITION_RUST) += msdos_rust.o msdos_rust_shim.o
obj-$(if $(CONFIG_OF_PARTITION_RUST),,$(CONFIG_OF_PARTITION)) += of.o
obj-$(CONFIG_OF_PARTITION_RUST) += of_rust.o of_rust_shim.o
obj-$(if $(CONFIG_OSF_PARTITION_RUST),,$(CONFIG_OSF_PARTITION)) += osf.o
obj-$(CONFIG_OSF_PARTITION_RUST) += osf_rust.o osf_rust_shim.o
obj-$(CONFIG_SGI_PARTITION) += sgi.o
obj-$(CONFIG_SGI_PARTITION_RUST) += sgi_rust.o sgi_rust_shim.o
obj-$(if $(CONFIG_SUN_PARTITION_RUST),,$(CONFIG_SUN_PARTITION)) += sun.o
obj-$(CONFIG_SUN_PARTITION_RUST) += sun_rust.o sun_rust_shim.o
obj-$(if $(CONFIG_ULTRIX_PARTITION_RUST),,$(CONFIG_ULTRIX_PARTITION)) += ultrix.o
obj-$(CONFIG_ULTRIX_PARTITION_RUST) += ultrix_rust.o ultrix_rust_shim.o

obj-$(if $(CONFIG_IBM_PARTITION_RUST),,$(CONFIG_IBM_PARTITION)) += ibm.o
obj-$(CONFIG_IBM_PARTITION_RUST) += ibm_rust.o ibm_rust_shim.o
obj-$(if $(CONFIG_EFI_PARTITION_RUST),,$(CONFIG_EFI_PARTITION)) += efi.o
obj-$(CONFIG_EFI_PARTITION_RUST) += efi_rust.o efi_rust_shim.o
obj-$(CONFIG_KARMA_PARTITION) += karma.o
obj-$(CONFIG_KARMA_PARTITION_RUST) += karma_rust.o karma_rust_shim.o
obj-$(if $(CONFIG_SYSV68_PARTITION_RUST),,$(CONFIG_SYSV68_PARTITION)) += sysv68.o
obj-$(CONFIG_SYSV68_PARTITION_RUST) += sysv68_rust.o sysv68_rust_shim.o
