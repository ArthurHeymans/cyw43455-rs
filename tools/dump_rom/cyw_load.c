// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/mmc/sdio_func.h>
#include <linux/mmc/sdio_ids.h>
#include <linux/mmc/sdio.h>
#include <linux/firmware.h>
#include <linux/delay.h>
#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/unaligned.h>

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

#define CC_BASE         0x18000000u
#define CC_EROMPTR      0x180000FCu
#define BCMA_IOCTL      0x408u
#define BCMA_RESET_CTL  0x800u
#define BCMA_IOCTL_CLK  0x1u
#define BCMA_IOCTL_FGC  0x2u
#define BCMA_IOCTL_CPUHALT 0x20u
#define BCMA_RESET_RST  0x1u

#define RAM_BASE        0x00198000u
#define TEL_BASE        0x0025F000u
#define TEL_SIZE        1024u

static char *fw_name = "cyw43455-rs-bare.bin";
module_param(fw_name, charp, 0444);

struct load_ctx {
	struct sdio_func *func;
	u32 sbwad;
	u32 cr4_wrap;
	u8 *tel1;
	u8 *tel2;
	struct dentry *dir;
};

static struct load_ctx *g_ctx;

static int bp_set_window(struct load_ctx *ctx, u32 addr)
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

static u32 bp_read32(struct load_ctx *ctx, u32 addr, int *err)
{
	int ret;
	u32 val = 0;

	ret = bp_set_window(ctx, addr);
	if (!ret)
		val = sdio_readl(ctx->func, (addr & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG, &ret);
	if (err)
		*err = ret;
	return val;
}

static int bp_write32(struct load_ctx *ctx, u32 addr, u32 val)
{
	int ret = bp_set_window(ctx, addr);
	if (!ret)
		sdio_writel(ctx->func, val, (addr & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG, &ret);
	return ret;
}

static int bp_rw(struct load_ctx *ctx, bool write, u32 addr, u8 *buf, size_t len)
{
	u8 *bounce = kmalloc(4096, GFP_KERNEL);
	size_t off = 0;
	int err = 0;

	if (!bounce)
		return -ENOMEM;

	while (off < len) {
		u32 cur = addr + off;
		u32 sdaddr = cur & SBSDIO_SB_OFT_ADDR_MASK;
		size_t chunk = min_t(size_t, 4096, len - off);
		size_t aligned;

		if (sdaddr + chunk > SBSDIO_SB_OFT_ADDR_LIMIT)
			chunk = SBSDIO_SB_OFT_ADDR_LIMIT - sdaddr;
		aligned = (chunk + 3) & ~3u;

		err = bp_set_window(ctx, cur);
		if (err)
			break;

		if (write) {
			memset(bounce, 0, aligned);
			memcpy(bounce, buf + off, chunk);
			err = sdio_memcpy_toio(ctx->func, sdaddr | SBSDIO_SB_ACCESS_2_4B_FLAG, bounce, aligned);
		} else {
			err = sdio_memcpy_fromio(ctx->func, bounce, sdaddr | SBSDIO_SB_ACCESS_2_4B_FLAG, aligned);
			if (!err)
				memcpy(buf + off, bounce, chunk);
		}
		if (err)
			break;
		off += chunk;
	}
	kfree(bounce);
	return err;
}

static u32 find_cr4_wrap(struct load_ctx *ctx, u32 erom)
{
	u32 p = erom;
	int i, err = 0;

	for (i = 0; i < 256; i++) {
		u32 w = bp_read32(ctx, p, &err);
		u32 kind = w & 0xf;
		u32 id, comp_b, wrap = 0;
		int j;

		if (err || kind == 0xf)
			break;
		if (kind != 0x1) {
			p += 4;
			continue;
		}
		id = (w >> 8) & 0xfff;
		comp_b = bp_read32(ctx, p + 4, &err);
		p += 8;
		if (((comp_b >> 4) & 0x7ffff) == 0 && ((comp_b >> 19) & 0x1f) == 0)
			continue;
		for (j = 0; j < 32; j++) {
			u32 aw = bp_read32(ctx, p, &err);
			u32 ak = aw & 0xf;
			if (err || ak == 0xf || ak == 0x1)
				break;
			p += 4;
			if (ak == 0x5) {
				u32 stype = (aw >> 6) & 0x3;
				u32 sz = (aw >> 4) & 0x3;
				u32 abase = aw & 0xfffff000u;
				if (sz == 0x3) {
					u32 sw = bp_read32(ctx, p, &err);
					p += 4;
					if (sw & 1)
						p += 4;
				}
				if ((stype == 2 || stype == 3) && !wrap)
					wrap = abase;
			}
		}
		if (id == 0x83e)
			return wrap;
	}
	return 0;
}

static ssize_t read_tel1(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	return simple_read_from_buffer(buf, len, ppos, g_ctx->tel1, TEL_SIZE);
}
static ssize_t read_tel2(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	return simple_read_from_buffer(buf, len, ppos, g_ctx->tel2, TEL_SIZE);
}
static const struct file_operations tel1_fops = { .owner = THIS_MODULE, .read = read_tel1, .llseek = default_llseek };
static const struct file_operations tel2_fops = { .owner = THIS_MODULE, .read = read_tel2, .llseek = default_llseek };

static void cr4_resetcore(struct load_ctx *ctx, u32 prereset, u32 reset, u32 postreset)
{
	int i, err = 0;
	u32 rst = bp_read32(ctx, ctx->cr4_wrap + BCMA_RESET_CTL, &err);
	if (!(rst & BCMA_RESET_RST)) {
		bp_write32(ctx, ctx->cr4_wrap + BCMA_IOCTL, prereset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
		bp_read32(ctx, ctx->cr4_wrap + BCMA_IOCTL, &err);
		bp_write32(ctx, ctx->cr4_wrap + BCMA_RESET_CTL, BCMA_RESET_RST);
		usleep_range(10, 20);
		for (i = 0; i < 30; i++) {
			if (bp_read32(ctx, ctx->cr4_wrap + BCMA_RESET_CTL, &err) == BCMA_RESET_RST)
				break;
			usleep_range(10, 20);
		}
	}
	bp_write32(ctx, ctx->cr4_wrap + BCMA_IOCTL, reset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
	bp_read32(ctx, ctx->cr4_wrap + BCMA_IOCTL, &err);

	for (i = 0; i < 50; i++) {
		if (!(bp_read32(ctx, ctx->cr4_wrap + BCMA_RESET_CTL, &err) & BCMA_RESET_RST))
			break;
		bp_write32(ctx, ctx->cr4_wrap + BCMA_RESET_CTL, 0);
		usleep_range(40, 60);
	}
	bp_write32(ctx, ctx->cr4_wrap + BCMA_IOCTL, postreset | BCMA_IOCTL_CLK);
	bp_read32(ctx, ctx->cr4_wrap + BCMA_IOCTL, &err);
}

static void hold_cr4_reset(struct load_ctx *ctx)
{
	int err = 0;
	u32 val = bp_read32(ctx, ctx->cr4_wrap + BCMA_IOCTL, &err) & BCMA_IOCTL_CPUHALT;
	cr4_resetcore(ctx, val, BCMA_IOCTL_CPUHALT, BCMA_IOCTL_CPUHALT);
}

static void release_cr4_reset(struct load_ctx *ctx)
{
	cr4_resetcore(ctx, BCMA_IOCTL_CPUHALT, 0, 0);
}

static int load_probe(struct sdio_func *func, const struct sdio_device_id *id)
{
	struct load_ctx *ctx;
	const struct firmware *fw = NULL;
	u8 clk = 0;
	u32 chipid, erom, rstvec, vec_rb;
	int err, i;

	if (func->num != 1)
		return -ENODEV;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	ctx->func = func;
	ctx->sbwad = 0xFFFFFFFFu;
	ctx->tel1 = kzalloc(TEL_SIZE, GFP_KERNEL);
	ctx->tel2 = kzalloc(TEL_SIZE, GFP_KERNEL);
	if (!ctx->tel1 || !ctx->tel2) {
		kfree(ctx->tel1);
		kfree(ctx->tel2);
		kfree(ctx);
		return -ENOMEM;
	}

	err = request_firmware(&fw, fw_name, &func->dev);
	if (err) {
		pr_err("cyw_load: request_firmware(%s) err=%d\n", fw_name, err);
		goto err_mem;
	}

	sdio_claim_host(func);
	err = sdio_set_block_size(func, 64);
	if (err)
		goto err_rel;
	err = sdio_enable_func(func);
	if (err)
		goto err_rel;

	sdio_writeb(func, SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_ALP_AVAIL_REQ, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(func, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if (clk & SBSDIO_ALP_AVAIL)
			break;
		msleep(10);
	}
	sdio_writeb(func, SBSDIO_HT_AVAIL_REQ, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(func, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if ((clk & (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL)) == (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL))
			break;
		msleep(10);
	}

	chipid = bp_read32(ctx, CC_BASE, &err);
	erom = bp_read32(ctx, CC_EROMPTR, &err);
	ctx->cr4_wrap = find_cr4_wrap(ctx, erom);
	pr_info("cyw_load: chipid=0x%08x erom=0x%08x cr4_wrap=0x%08x fw_size=%zu\n",
		chipid, erom, ctx->cr4_wrap, fw->size);
	if (!ctx->cr4_wrap) {
		err = -ENODEV;
		goto err_rel;
	}

	hold_cr4_reset(ctx);
	/* Zero telemetry region before starting bare-metal firmware. */
	{
		u8 *zeros = kzalloc(TEL_SIZE, GFP_KERNEL);
		if (zeros) {
			bp_rw(ctx, true, TEL_BASE, zeros, TEL_SIZE);
			kfree(zeros);
		}
	}

	err = bp_rw(ctx, true, RAM_BASE, (u8 *)fw->data, fw->size);
	if (err) {
		pr_err("cyw_load: upload RAM err=%d\n", err);
		goto err_rel;
	}
	rstvec = get_unaligned_le32(fw->data);
	err = bp_write32(ctx, 0x00000000u, rstvec);
	vec_rb = bp_read32(ctx, 0x00000000u, &err);
	pr_info("cyw_load: rstvec=0x%08x readback=0x%08x err=%d\n", rstvec, vec_rb, err);

	release_cr4_reset(ctx);
	pr_info("cyw_load: CR4 released, waiting for telemetry...\n");
	msleep(150);
	bp_rw(ctx, false, TEL_BASE, ctx->tel1, TEL_SIZE);
	msleep(150);
	bp_rw(ctx, false, TEL_BASE, ctx->tel2, TEL_SIZE);
	sdio_release_host(func);
	release_firmware(fw);

	pr_info("cyw_load: tel1 magic=%.8s state=0x%x beat=%u cyc=%llu cores=%u\n",
		ctx->tel1,
		get_unaligned_le32(ctx->tel1 + 12),
		get_unaligned_le32(ctx->tel1 + 16),
		(unsigned long long)get_unaligned_le64(ctx->tel1 + 24),
		get_unaligned_le32(ctx->tel1 + 60));
	pr_info("cyw_load: tel2 magic=%.8s state=0x%x beat=%u cyc=%llu cores=%u\n",
		ctx->tel2,
		get_unaligned_le32(ctx->tel2 + 12),
		get_unaligned_le32(ctx->tel2 + 16),
		(unsigned long long)get_unaligned_le64(ctx->tel2 + 24),
		get_unaligned_le32(ctx->tel2 + 60));

	ctx->dir = debugfs_create_dir("cyw43455_load", NULL);
	if (!IS_ERR_OR_NULL(ctx->dir)) {
		debugfs_create_file("tel1", 0400, ctx->dir, NULL, &tel1_fops);
		debugfs_create_file("tel2", 0400, ctx->dir, NULL, &tel2_fops);
	}
	g_ctx = ctx;
	sdio_set_drvdata(func, ctx);
	return 0;

err_rel:
	sdio_disable_func(func);
	sdio_release_host(func);
	release_firmware(fw);
err_mem:
	kfree(ctx->tel1);
	kfree(ctx->tel2);
	kfree(ctx);
	return err;
}

static void load_remove(struct sdio_func *func)
{
	struct load_ctx *ctx = sdio_get_drvdata(func);
	if (!ctx)
		return;
	debugfs_remove_recursive(ctx->dir);
	sdio_claim_host(func);
	if (ctx->cr4_wrap)
		hold_cr4_reset(ctx);
	sdio_disable_func(func);
	sdio_release_host(func);
	kfree(ctx->tel1);
	kfree(ctx->tel2);
	kfree(ctx);
	g_ctx = NULL;
	pr_info("cyw_load: removed\n");
}

static const struct sdio_device_id load_ids[] = {
	{ SDIO_DEVICE(0x02d0, 0x4345) },
	{ /* end */ }
};
MODULE_DEVICE_TABLE(sdio, load_ids);

static struct sdio_driver load_driver = {
	.name = "cyw43455_bare_load",
	.id_table = load_ids,
	.probe = load_probe,
	.remove = load_remove,
};

module_sdio_driver(load_driver);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("CYW43455 SDIO bare-metal firmware loader");
