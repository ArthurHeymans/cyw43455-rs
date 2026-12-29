// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mmc/sdio_func.h>
#include <linux/mmc/sdio_ids.h>
#include <linux/mmc/sdio.h>
#include <linux/delay.h>
#include <linux/vmalloc.h>
#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/slab.h>

#define SBSDIO_FUNC1_SBADDRLOW      0x1000A
#define SBSDIO_FUNC1_CHIPCLKCSR     0x1000E
#define SBSDIO_FORCE_HW_CLKREQ_OFF  0x20
#define SBSDIO_ALP_AVAIL_REQ        0x08
#define SBSDIO_HT_AVAIL_REQ         0x10
#define SBSDIO_ALP_AVAIL            0x40
#define SBSDIO_HT_AVAIL             0x80
#define SBSDIO_SB_OFT_ADDR_MASK     0x07FFF
#define SBSDIO_SB_OFT_ADDR_LIMIT    0x08000
#define SBSDIO_SB_ACCESS_2_4B_FLAG  0x08000
#define SBSDIO_SBWINDOW_MASK        0xFFFF8000

#define ROM_BASE 0x00000000u
#define ROM_SIZE 0x000B0000u /* 704 KiB */
#define RAM_BASE 0x00198000u
#define RAM_SIZE 0x000C8000u /* 800 KiB */

struct dump_ctx {
	struct sdio_func *func;
	u32 sbwad;
	u8 *rom;
	u8 *ram;
	int rom_err;
	int ram_err;
	struct dentry *dir;
};

static struct dump_ctx *g_ctx;

static int bp_set_window(struct dump_ctx *ctx, u32 addr)
{
	u32 bar0 = addr & SBSDIO_SBWINDOW_MASK;
	u32 v;
	int i, err = 0;

	if (bar0 == ctx->sbwad)
		return 0;

	v = bar0 >> 8;
	for (i = 0; i < 3 && !err; i++, v >>= 8)
		sdio_writeb(ctx->func, v & 0xff, SBSDIO_FUNC1_SBADDRLOW + i, &err);

	if (!err)
		ctx->sbwad = bar0;
	return err;
}

static u32 bp_read32(struct dump_ctx *ctx, u32 addr, int *err)
{
	int ret;
	u32 val = 0;

	ret = bp_set_window(ctx, addr);
	if (!ret) {
		u32 sdaddr = (addr & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG;
		val = sdio_readl(ctx->func, sdaddr, &ret);
	}
	if (err)
		*err = ret;
	return val;
}

static int bp_read_buf(struct dump_ctx *ctx, u32 addr, u8 *dst, size_t len)
{
	u8 *bounce;
	size_t off = 0;
	int err = 0;

	bounce = kmalloc(4096, GFP_KERNEL);
	if (!bounce)
		return -ENOMEM;

	while (off < len) {
		u32 cur = addr + off;
		u32 sdaddr = cur & SBSDIO_SB_OFT_ADDR_MASK;
		size_t chunk = min_t(size_t, 4096, len - off);
		if (sdaddr + chunk > SBSDIO_SB_OFT_ADDR_LIMIT)
			chunk = SBSDIO_SB_OFT_ADDR_LIMIT - sdaddr;

		err = bp_set_window(ctx, cur);
		if (err) {
			pr_err("dump_rom: set_window 0x%08x err=%d\n", cur, err);
			break;
		}
		err = sdio_memcpy_fromio(ctx->func, bounce,
					 sdaddr | SBSDIO_SB_ACCESS_2_4B_FLAG, chunk);
		if (err) {
			pr_err("dump_rom: read 0x%08x len=%zu err=%d\n", cur, chunk, err);
			break;
		}
		memcpy(dst + off, bounce, chunk);
		off += chunk;
	}

	kfree(bounce);
	return err;
}

static ssize_t read_rom(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	if (!g_ctx || !g_ctx->rom)
		return -ENODEV;
	return simple_read_from_buffer(buf, len, ppos, g_ctx->rom, ROM_SIZE);
}

static ssize_t read_ram(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	if (!g_ctx || !g_ctx->ram)
		return -ENODEV;
	return simple_read_from_buffer(buf, len, ppos, g_ctx->ram, RAM_SIZE);
}

static const struct file_operations rom_fops = {
	.owner = THIS_MODULE,
	.read = read_rom,
	.llseek = default_llseek,
};

static const struct file_operations ram_fops = {
	.owner = THIS_MODULE,
	.read = read_ram,
	.llseek = default_llseek,
};

static int dump_probe(struct sdio_func *func, const struct sdio_device_id *id)
{
	struct dump_ctx *ctx;
	u8 clk = 0;
	int err, i;
	u32 chipid;

	if (func->num != 1)
		return -ENODEV;

	pr_info("dump_rom: probing vendor=0x%04x device=0x%04x func=%d\n",
		func->vendor, func->device, func->num);

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	ctx->func = func;
	ctx->sbwad = 0xFFFFFFFFu;
	ctx->rom = vmalloc(ROM_SIZE);
	ctx->ram = vmalloc(RAM_SIZE);
	if (!ctx->rom || !ctx->ram) {
		vfree(ctx->rom);
		vfree(ctx->ram);
		kfree(ctx);
		return -ENOMEM;
	}

	sdio_claim_host(func);
	err = sdio_enable_func(func);
	if (err) {
		pr_err("dump_rom: sdio_enable_func err=%d\n", err);
		goto err_release;
	}

	sdio_writeb(func, SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_ALP_AVAIL_REQ,
		    SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(func, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if (clk & SBSDIO_ALP_AVAIL)
			break;
		msleep(10);
	}
	pr_info("dump_rom: after ALP req clk=0x%02x err=%d\n", clk, err);

	sdio_writeb(func, SBSDIO_HT_AVAIL_REQ, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(func, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if ((clk & (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL)) == (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL))
			break;
		msleep(10);
	}
	pr_info("dump_rom: after HT req clk=0x%02x err=%d\n", clk, err);

	chipid = bp_read32(ctx, 0x18000000u, &err);
	pr_info("dump_rom: chipid @0x18000000 = 0x%08x err=%d\n", chipid, err);

	ctx->rom_err = bp_read_buf(ctx, ROM_BASE, ctx->rom, ROM_SIZE);
	pr_info("dump_rom: ROM read err=%d first16=%*ph\n", ctx->rom_err, 16, ctx->rom);

	ctx->ram_err = bp_read_buf(ctx, RAM_BASE, ctx->ram, RAM_SIZE);
	pr_info("dump_rom: RAM read err=%d first16=%*ph\n", ctx->ram_err, 16, ctx->ram);

	sdio_release_host(func);

	ctx->dir = debugfs_create_dir("cyw43455_dump", NULL);
	if (!IS_ERR_OR_NULL(ctx->dir)) {
		debugfs_create_file("rom", 0400, ctx->dir, NULL, &rom_fops);
		debugfs_create_file("ram", 0400, ctx->dir, NULL, &ram_fops);
	}

	g_ctx = ctx;
	sdio_set_drvdata(func, ctx);
	return 0;

err_release:
	sdio_release_host(func);
	vfree(ctx->rom);
	vfree(ctx->ram);
	kfree(ctx);
	return err;
}

static void dump_remove(struct sdio_func *func)
{
	struct dump_ctx *ctx = sdio_get_drvdata(func);
	if (!ctx)
		return;
	debugfs_remove_recursive(ctx->dir);
	sdio_claim_host(func);
	sdio_disable_func(func);
	sdio_release_host(func);
	vfree(ctx->rom);
	vfree(ctx->ram);
	kfree(ctx);
	g_ctx = NULL;
	pr_info("dump_rom: removed\n");
}

static const struct sdio_device_id dump_ids[] = {
	{ SDIO_DEVICE(0x02d0, 0x4345) },
	{ /* end */ }
};
MODULE_DEVICE_TABLE(sdio, dump_ids);

static struct sdio_driver dump_driver = {
	.name = "cyw43455_dump_rom",
	.id_table = dump_ids,
	.probe = dump_probe,
	.remove = dump_remove,
};

module_sdio_driver(dump_driver);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CYW43455 SDIO backplane ROM/RAM dumper");
