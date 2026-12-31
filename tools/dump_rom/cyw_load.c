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
#define SBSDIO_FUNC1_SDIOPULLUP     0x1000F
#define SBSDIO_FORCE_ALP            0x01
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
#define D11_BASE        0x18001000u
#define SDIO_BASE       0x18004000u
#define BCMA_IOCTL      0x408u
#define BCMA_RESET_CTL  0x800u
#define BCMA_IOCTL_CLK  0x1u
#define BCMA_IOCTL_FGC  0x2u
#define BCMA_IOCTL_CPUHALT 0x20u
#define D11_IOCTL_PHYCLOCKEN  0x04u
#define D11_IOCTL_PHYRESET    0x08u
#define BCMA_RESET_RST  0x1u

#define RAM_BASE        0x00198000u
#define DMA_RING_BASE   0x00230000u
#define UCODE_STAGE     0x00244000u
#define UCODE_STAGE_MAX 0x00018000u
#define TEL_BASE        0x0025F000u
#define D11_REP_BASE    0x0025F400u
#define PHY_REP_BASE    0x0025F500u
#define RX_REP_BASE     0x0025F600u
#define TX_REP_BASE     0x0025F800u
#define TEL_SIZE        1024u
#define D11_REP_SIZE    128u
#define PHY_REP_SIZE    128u
#define RX_REP_SIZE     512u
#define TX_REP_SIZE     256u
#define RX_SAMPLE_LEN   160u

#define TEL_OFF_VER         8u
#define TEL_OFF_STATE       12u
#define TEL_OFF_BEAT        16u
#define TEL_OFF_EXC_KIND    20u
#define TEL_OFF_SCTLR       48u
#define TEL_OFF_EXC_PC      384u
#define TEL_OFF_EXC_LR      388u
#define TEL_OFF_INTSTATUS   412u
#define TEL_OFF_RX_FRAMES   416u
/* Frames the firmware can queue: its 16 descriptors, less the gap and the frame it keeps
 * in case the host could not read it. */
/* Answers that wait for the host at most (`ToHost::room` with 64 buffers) */
#define TX_RING_FRAMES 45
#define BURST_FRAMES 56
#define TEL_OFF_TX_FRAMES   420u
#define TEL_OFF_RX_ERRORS   424u
#define TEL_OFF_EXC_SPSR    712u
#define TEL_OFF_DMA_ERRS    716u
#define TEL_OFF_RX_DROPPED  720u

static char *fw_name = "cyw43455-rs-bare.bin";
module_param(fw_name, charp, 0444);

static int test_mode;
module_param(test_mode, int, 0444);

static bool load_ucode = true;
module_param(load_ucode, bool, 0444);

struct load_ctx {
	struct sdio_func *func1;
	struct sdio_func *func2;
	u32 sbwad;
	u32 cr4_wrap;
	u32 d11_wrap;
	u32 expected_iv_cnt;
	u8 *tel1;
	u8 *tel2;
	u8 *echo_rx;
	int echo_len;
	struct dentry *dir;
};

static struct load_ctx g_ctx;

static int bp_set_window(struct load_ctx *ctx, u32 addr)
{
	u32 bar0 = addr & SBSDIO_SBWINDOW_MASK;
	u32 v;
	int i, err = 0;

	if (bar0 == ctx->sbwad)
		return 0;

	v = bar0 >> 8;
	for (i = 0; i < 3 && !err; i++, v >>= 8)
		sdio_writeb(ctx->func1, v & 0xff, SBSDIO_FUNC1_SBADDRLOW + i, &err);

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
		val = sdio_readl(ctx->func1, (addr & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG, &ret);
	if (err)
		*err = ret;
	return val;
}

static int bp_write32(struct load_ctx *ctx, u32 addr, u32 val)
{
	int ret = bp_set_window(ctx, addr);
	if (!ret)
		sdio_writel(ctx->func1, val, (addr & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG, &ret);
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
			err = sdio_memcpy_toio(ctx->func1, sdaddr | SBSDIO_SB_ACCESS_2_4B_FLAG, bounce, aligned);
		} else {
			err = sdio_memcpy_fromio(ctx->func1, bounce, sdaddr | SBSDIO_SB_ACCESS_2_4B_FLAG, aligned);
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

static void find_wraps(struct load_ctx *ctx, u32 erom)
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
			if ((ak & 0x7) == 0x5) {
				u32 stype = (aw >> 6) & 0x3;
				u32 sz = (aw >> 4) & 0x3;
				u32 abase = aw & 0xfffff000u;
				if (ak & 0x8)
					p += 4;
				if (sz == 0x3) {
					u32 sw = bp_read32(ctx, p, &err);
					p += 4;
					if (sw & 0x8)
						p += 4;
				}
				if ((stype == 2 || stype == 3) && !wrap)
					wrap = abase;
			}
		}
		if (id == 0x83e)
			ctx->cr4_wrap = wrap;
		else if (id == 0x812 && !ctx->d11_wrap)
			ctx->d11_wrap = wrap;
	}
}

static int core_disable(struct load_ctx *ctx, u32 wrap, u32 prereset, u32 reset)
{
	int i, err = 0;
	u32 rst;

	if (!wrap)
		return -ENODEV;
	rst = bp_read32(ctx, wrap + BCMA_RESET_CTL, &err);
	if (err)
		return err;
	if (rst & BCMA_RESET_RST)
		return 0;
	bp_write32(ctx, wrap + BCMA_IOCTL, prereset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
	bp_read32(ctx, wrap + BCMA_IOCTL, &err);
	usleep_range(10, 20);
	bp_write32(ctx, wrap + BCMA_RESET_CTL, BCMA_RESET_RST);
	for (i = 0; i < 30; i++) {
		rst = bp_read32(ctx, wrap + BCMA_RESET_CTL, &err);
		if (!err && (rst & BCMA_RESET_RST))
			break;
		usleep_range(10, 20);
	}
	if (!(rst & BCMA_RESET_RST))
		return -ETIMEDOUT;
	bp_write32(ctx, wrap + BCMA_IOCTL, reset | BCMA_IOCTL_FGC | BCMA_IOCTL_CLK);
	bp_read32(ctx, wrap + BCMA_IOCTL, &err);
	return err;
}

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

static int hold_passive(struct load_ctx *ctx)
{
	int err = 0;
	u32 val = bp_read32(ctx, ctx->cr4_wrap + BCMA_IOCTL, &err) & BCMA_IOCTL_CPUHALT;
	cr4_resetcore(ctx, val, BCMA_IOCTL_CPUHALT, BCMA_IOCTL_CPUHALT);
	/* Keep D11 disabled so it cannot DMA into our SRAM rings. */
	return core_disable(ctx, ctx->d11_wrap, D11_IOCTL_PHYRESET | D11_IOCTL_PHYCLOCKEN, D11_IOCTL_PHYCLOCKEN);
}

static void release_cr4_reset(struct load_ctx *ctx)
{
	cr4_resetcore(ctx, BCMA_IOCTL_CPUHALT, 0, 0);
}

static void dump_sdio_regs(struct load_ctx *ctx, const char *tag)
{
	int err = 0;
	pr_info("cyw_load: [%s] cc=0x%08x cs=0x%08x is=0x%08x him=0x%08x im=0x%08x hmb=0x%08x\n",
		tag,
		bp_read32(ctx, SDIO_BASE + 0x00, &err),
		bp_read32(ctx, SDIO_BASE + 0x04, &err),
		bp_read32(ctx, SDIO_BASE + 0x20, &err),
		bp_read32(ctx, SDIO_BASE + 0x24, &err),
		bp_read32(ctx, SDIO_BASE + 0x28, &err),
		bp_read32(ctx, SDIO_BASE + 0x44, &err));
	pr_info("cyw_load: [%s] xmt0 ctrl=0x%08x ptr=0x%08x lo=0x%08x hi=0x%08x s0=0x%08x s1=0x%08x\n",
		tag,
		bp_read32(ctx, SDIO_BASE + 0x200, &err),
		bp_read32(ctx, SDIO_BASE + 0x204, &err),
		bp_read32(ctx, SDIO_BASE + 0x208, &err),
		bp_read32(ctx, SDIO_BASE + 0x20c, &err),
		bp_read32(ctx, SDIO_BASE + 0x210, &err),
		bp_read32(ctx, SDIO_BASE + 0x214, &err));
	pr_info("cyw_load: [%s] rcv0 ctrl=0x%08x ptr=0x%08x lo=0x%08x hi=0x%08x s0=0x%08x s1=0x%08x\n",
		tag,
		bp_read32(ctx, SDIO_BASE + 0x220, &err),
		bp_read32(ctx, SDIO_BASE + 0x224, &err),
		bp_read32(ctx, SDIO_BASE + 0x228, &err),
		bp_read32(ctx, SDIO_BASE + 0x22c, &err),
		bp_read32(ctx, SDIO_BASE + 0x230, &err),
		bp_read32(ctx, SDIO_BASE + 0x234, &err));
}

static void dump_d11_regs(struct load_ctx *ctx, const char *tag)
{
	int err = 0;
	u32 rst, ioctl;

	if (!ctx->d11_wrap)
		return;
	rst = bp_read32(ctx, ctx->d11_wrap + BCMA_RESET_CTL, &err);
	if (err)
		return;
	ioctl = bp_read32(ctx, ctx->d11_wrap + BCMA_IOCTL, &err);
	if (err)
		return;
	if (rst & BCMA_RESET_RST) {
		pr_info("cyw_load: [%s-d11] in reset (rst=0x%x ioctl=0x%x)\n", tag, rst, ioctl);
		return;
	}
	pr_info("cyw_load: [%s-d11] active (rst=0x%x ioctl=0x%x mc=0x%08x clk=0x%08x)\n",
		tag, rst, ioctl,
		bp_read32(ctx, D11_BASE + 0x120, &err),
		bp_read32(ctx, D11_BASE + 0x1e0, &err));
}

static int stage_ucode_if_present(struct load_ctx *ctx)
{
	const struct firmware *uc = NULL, *tpl = NULL, *iv = NULL;
	u8 zeros[20] = { 0 };
	u8 hdr[20];
	size_t tpl_sz = 0, iv_sz = 0, total;
	int err;

	/* Always clear the staging header first so stale images can never be reused. */
	err = bp_rw(ctx, true, UCODE_STAGE, zeros, sizeof(zeros));
	if (err)
		return err;

	if (!load_ucode)
		return 0;

	err = request_firmware(&uc, "cyw43455-ucode.bin", &ctx->func1->dev);
	if (err) {
		pr_info("cyw_load: no cyw43455-ucode.bin (%d); skipping ucode stage\n", err);
		return 0;
	}
	if (request_firmware(&tpl, "cyw43455-tpl.bin", &ctx->func1->dev) == 0)
		tpl_sz = tpl->size;
	err = request_firmware(&iv, "cyw43455-initvals.bin", &ctx->func1->dev);
	if (err) {
		pr_err("cyw_load: cyw43455-initvals.bin required (%d)\n", err);
		goto out_rel;
	}
	iv_sz = iv->size;

	if (uc->size < 4 || (uc->size & 3) || (tpl_sz & 3) || iv_sz == 0 || (iv_sz & 7) ||
	    uc->size > UCODE_STAGE_MAX || tpl_sz > UCODE_STAGE_MAX || iv_sz > UCODE_STAGE_MAX) {
		err = -EINVAL;
		goto out_rel;
	}
	ctx->expected_iv_cnt = (u32)(iv_sz / 8);
	total = sizeof(hdr) + uc->size + tpl_sz + iv_sz;
	if (total > UCODE_STAGE_MAX) {
		err = -EFBIG;
		goto out_rel;
	}

	/* Write payload BEFORE header/magic so a partial copy never looks valid. */
	err = bp_rw(ctx, true, UCODE_STAGE + sizeof(hdr), (u8 *)uc->data, uc->size);
	if (!err && tpl)
		err = bp_rw(ctx, true, UCODE_STAGE + sizeof(hdr) + uc->size, (u8 *)tpl->data, tpl_sz);
	if (!err && iv)
		err = bp_rw(ctx, true, UCODE_STAGE + sizeof(hdr) + uc->size + tpl_sz, (u8 *)iv->data, iv_sz);
	if (err)
		goto out_rel;

	memcpy(hdr, "CYWUCOD2", 8);
	put_unaligned_le32((u32)uc->size, hdr + 8);
	put_unaligned_le32((u32)tpl_sz, hdr + 12);
	put_unaligned_le32((u32)iv_sz, hdr + 16);
	err = bp_rw(ctx, true, UCODE_STAGE, hdr, sizeof(hdr));
	if (!err)
		pr_info("cyw_load: staged ucode=%zu tpl=%zu initvals=%zu @0x%08x\n",
			uc->size, tpl_sz, iv_sz, UCODE_STAGE);

out_rel:
	if (iv)
		release_firmware(iv);
	if (tpl)
		release_firmware(tpl);
	release_firmware(uc);
	return err;
}

static int wait_and_check_phy_report(struct load_ctx *ctx)
{
	u8 buf[PHY_REP_SIZE];
	u32 state, err_code, rid, phyv, wr_ok;
	int i, err = -ETIMEDOUT;

	if (!load_ucode)
		return 0;
	for (i = 0; i < 100; i++) {
		if (!bp_rw(ctx, false, PHY_REP_BASE, buf, sizeof(buf)) &&
		    memcmp(buf, "CYWPHY01", 8) == 0) {
			err = 0;
			break;
		}
		msleep(10);
	}
	if (err) {
		pr_err("cyw_load: [phy-rs] timed out waiting for CYWPHY01\n");
		return err;
	}
	state = get_unaligned_le32(buf + 8);
	err_code = get_unaligned_le32(buf + 12);
	rid = get_unaligned_le32(buf + 16);
	phyv = get_unaligned_le32(buf + 20);
	wr_ok = get_unaligned_le32(buf + 60);
	pr_info("cyw_load: [phy-rs] state=0x%x err=%u radio_id=0x%08x (0.%u.%u.%u) phyv=0x%04x bbcfg=0x%04x\n",
		state, err_code, rid,
		(rid >> 16) & 0xff, (rid >> 8) & 0xff, rid & 0xff,
		phyv, get_unaligned_le32(buf + 24));
	pr_info("cyw_load: [phy-rs] phy[0b,0c,400,401]=%04x,%04x,%04x,%04x radio[0..3]=%04x,%04x,%04x,%04x wr_ok=%u (0x%04x==0x%04x) mc=0x%08x psm=0x%08x\n",
		get_unaligned_le32(buf + 28), get_unaligned_le32(buf + 32),
		get_unaligned_le32(buf + 36), get_unaligned_le32(buf + 40),
		get_unaligned_le32(buf + 44), get_unaligned_le32(buf + 48),
		get_unaligned_le32(buf + 52), get_unaligned_le32(buf + 56),
		wr_ok, get_unaligned_le32(buf + 64), get_unaligned_le32(buf + 68),
		get_unaligned_le32(buf + 72), get_unaligned_le32(buf + 76));

	if (state != 1 || err_code != 0 || rid != 0x0058030bu ||
	    (phyv & 0xfffu) != 0xb14u || wr_ok != 1)
		return -EIO;
	return 0;
}

static void try_print_beacon_info(const char *tag, const u8 *sample, u32 slen)
{
	u32 off;

	for (off = 24; off + 36 <= slen; off++) {
		/* Look for 802.11 Beacon FC (0x0080) with broadcast DA (ff:ff:ff:ff:ff:ff) */
		if (sample[off] == 0x80 && sample[off + 1] == 0x00 &&
		    sample[off + 4] == 0xff && sample[off + 5] == 0xff &&
		    sample[off + 6] == 0xff && sample[off + 7] == 0xff &&
		    sample[off + 8] == 0xff && sample[off + 9] == 0xff) {
			const u8 *bssid = sample + off + 16;
			u32 ie_off = off + 24 + 12; /* mac hdr + fixed params */
			u32 ssid_len = 0;
			char ssid[33];

			memset(ssid, 0, sizeof(ssid));
			if (ie_off + 2 <= slen && sample[ie_off] == 0) {
				ssid_len = sample[ie_off + 1];
				if (ssid_len > 32)
					ssid_len = 32;
				if (ie_off + 2 + ssid_len <= slen)
					memcpy(ssid, sample + ie_off + 2, ssid_len);
			}
			pr_info("cyw_load: [rx-rs] %s BEACON @off=%u bssid=%pM ssid=\"%s\" (len=%u)\n",
				tag, off, bssid, ssid, ssid_len);
			return;
		}
	}
}

static int wait_and_check_rx_report(struct load_ctx *ctx)
{
	u8 *buf;
	int i, err = -ETIMEDOUT;
	u32 state, err_code, rx_frames, bcn_frames, slen, bslen;

	if (!load_ucode)
		return 0;

	buf = kzalloc(RX_REP_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	/* Allow up to ~3.5s for AC-PHY init + ch 6/1/11 scan (350ms each). */
	for (i = 0; i < 350; i++) {
		if (!bp_rw(ctx, false, RX_REP_BASE, buf, RX_REP_SIZE) &&
		    memcmp(buf, "CYWRX001", 8) == 0) {
			err = 0;
			break;
		}
		msleep(10);
	}
	if (err) {
		pr_err("cyw_load: [rx-rs] timed out waiting for CYWRX001\n");
		kfree(buf);
		return err;
	}

	state = get_unaligned_le32(buf + 8);
	err_code = get_unaligned_le32(buf + 12);
	rx_frames = get_unaligned_le32(buf + 72);
	bcn_frames = get_unaligned_le32(buf + 76);
	slen = get_unaligned_le32(buf + 100);
	bslen = get_unaligned_le32(buf + 264);

	pr_info("cyw_load: [rx-rs] state=0x%x err=%u rc_cal=%08x,%08x,%08x pll=0x%04x ch=%u (%uMHz)\n",
		state, err_code,
		get_unaligned_le32(buf + 16),
		get_unaligned_le32(buf + 20),
		get_unaligned_le32(buf + 24),
		get_unaligned_le32(buf + 28),
		get_unaligned_le32(buf + 32),
		get_unaligned_le32(buf + 36));
	pr_info("cyw_load: [rx-rs] mc=0x%08x mis=0x%08x psm=0x%08x tsf=%u->%u d11_rx=ctrl:%08x s0:%08x s1:%08x\n",
		get_unaligned_le32(buf + 40),
		get_unaligned_le32(buf + 44),
		get_unaligned_le32(buf + 48),
		get_unaligned_le32(buf + 52),
		get_unaligned_le32(buf + 56),
		get_unaligned_le32(buf + 60),
		get_unaligned_le32(buf + 64),
		get_unaligned_le32(buf + 68));
	pr_info("cyw_load: [rx-rs] frames=%u beacon=%u mgmt=%u data=%u ctrl=%u fcs_ok=%u last_hw_len=%u slen=%u bslen=%u\n",
		rx_frames, bcn_frames,
		get_unaligned_le32(buf + 80),
		get_unaligned_le32(buf + 84),
		get_unaligned_le32(buf + 88),
		get_unaligned_le32(buf + 92),
		get_unaligned_le32(buf + 96),
		slen, bslen);
	pr_info("cyw_load: [rx-rs] pll_ch[1,6,11]=%04x,%04x,%04x pdbg=0x%08x dbgst=%u\n",
		get_unaligned_le32(buf + 428),
		get_unaligned_le32(buf + 432),
		get_unaligned_le32(buf + 436),
		get_unaligned_le32(buf + 480),
		get_unaligned_le32(buf + 484));
	pr_info("cyw_load: [rx-rs] dbg_phy[003,047,048,049,19e,400]=%04x,%04x,%04x,%04x,%04x,%04x dbg_rad[03,26,2c,3b]=%04x,%04x,%04x,%04x\n",
		get_unaligned_le32(buf + 440),
		get_unaligned_le32(buf + 444),
		get_unaligned_le32(buf + 448),
		get_unaligned_le32(buf + 452),
		get_unaligned_le32(buf + 456),
		get_unaligned_le32(buf + 460),
		get_unaligned_le32(buf + 464),
		get_unaligned_le32(buf + 468),
		get_unaligned_le32(buf + 472),
		get_unaligned_le32(buf + 476));
	if (slen > 0 && slen <= RX_SAMPLE_LEN) {
		print_hex_dump(KERN_INFO, "cyw_load: [rx-rs] sample: ", DUMP_PREFIX_OFFSET,
			       16, 1, buf + 104, min_t(u32, slen, 96), false);
		try_print_beacon_info("sample", buf + 104, slen);
	}
	if (bslen > 0 && bslen <= RX_SAMPLE_LEN) {
		print_hex_dump(KERN_INFO, "cyw_load: [rx-rs] beacon: ", DUMP_PREFIX_OFFSET,
			       16, 1, buf + 268, min_t(u32, bslen, 128), false);
		try_print_beacon_info("beacon", buf + 268, bslen);
	}
	u32 fcs_ok = get_unaligned_le32(buf + 92);

	kfree(buf);
	if (state != 1 || err_code != 0 || bcn_frames == 0 || fcs_ok == 0)
		return -EIO;
	return 0;
}

static int wait_and_check_tx_report(struct load_ctx *ctx)
{
	u8 buf[TX_REP_SIZE];
	u32 state, err_code, wanted, acked, responses;
	int i;

	if (!load_ucode)
		return 0;

	for (i = 0; i < 200; i++) {
		if (!bp_rw(ctx, false, TX_REP_BASE, buf, sizeof(buf)) &&
		    memcmp(buf, "CYWTX002", 8) == 0)
			break;
		msleep(10);
	}
	if (i == 200) {
		pr_err("cyw_load: [tx-rs] timed out waiting for CYWTX002\n");
		return -ETIMEDOUT;
	}

	state = get_unaligned_le32(buf + 8);
	err_code = get_unaligned_le32(buf + 12);
	wanted = get_unaligned_le32(buf + 20);
	acked = get_unaligned_le32(buf + 28);
	responses = get_unaligned_le32(buf + 36);

	pr_info("cyw_load: [tx-rs] state=0x%x err=%u queued=%u completed=%u attempts=%u mis=0x%08x\n",
		state, err_code, get_unaligned_le32(buf + 16),
		get_unaligned_le32(buf + 24), get_unaligned_le32(buf + 32),
		get_unaligned_le32(buf + 40));
	pr_info("cyw_load: [tx-rs] peer=%pM acked=%u/%u probe_responses=%u\n",
		buf + 44, acked, wanted, responses);
	if (state != 1) {
		/* `PhyError` in the firmware. */
		pr_err("cyw_load: [tx-rs] FAIL: %s (err=%u)\n",
		       err_code == 7 ? "no access point heard on channel 1" : "check did not finish",
		       err_code);
		return -EIO;
	}
	if (acked == 0 || responses == 0) {
		pr_err("cyw_load: [tx-rs] FAIL: nothing acknowledged or answered us\n");
		return -EIO;
	}
	pr_info("cyw_load: [tx-rs] on-air TX PASS\n");
	return 0;
}

static int wait_and_check_d11_report(struct load_ctx *ctx)
{
	u8 buf[D11_REP_SIZE];
	int i, err = -ETIMEDOUT;
	u32 state, err_code, shm_ok, amt_ok, poison_ok, rb_ok, mismatches;

	for (i = 0; i < 150; i++) {
		if (!bp_rw(ctx, false, D11_REP_BASE, buf, sizeof(buf)) &&
		    memcmp(buf, "CYWD11R2", 8) == 0) {
			err = 0;
			break;
		}
		msleep(10);
	}
	if (err) {
		pr_err("cyw_load: [d11-rs] timed out waiting for CYWD11R2\n");
		return err;
	}

	state = get_unaligned_le32(buf + 8);
	err_code = get_unaligned_le32(buf + 12);
	shm_ok = get_unaligned_le32(buf + 36);
	amt_ok = get_unaligned_le32(buf + 40);
	rb_ok = get_unaligned_le32(buf + 48);
	poison_ok = get_unaligned_le32(buf + 104);
	mismatches = get_unaligned_le32(buf + 108);

	pr_info("cyw_load: [d11-rs] magic=%.8s state=0x%x err=%u clk=0x%08x cap=0x%08x phyv=0x%04x pdbg=0x%08x mc=0x%08x\n",
		buf, state, err_code,
		get_unaligned_le32(buf + 16),
		get_unaligned_le32(buf + 20),
		get_unaligned_le32(buf + 24),
		get_unaligned_le32(buf + 28),
		get_unaligned_le32(buf + 32));
	pr_info("cyw_load: [d11-rs] shm_ok=%u amt_ok=%u poison_ok=%u ucode=%uB rb_ok=%u mismatches=%u first_bad=0x%x tpl=0x%x/%uB\n",
		shm_ok, amt_ok, poison_ok,
		get_unaligned_le32(buf + 44),
		rb_ok, mismatches,
		get_unaligned_le32(buf + 112),
		get_unaligned_le32(buf + 52),
		get_unaligned_le32(buf + 56));
	{
		u32 tsf0 = get_unaligned_le32(buf + 68);
		u32 tsf1 = get_unaligned_le32(buf + 72);
		u32 tsf_d = tsf1 - tsf0;
		u32 dbg_pre = get_unaligned_le32(buf + 84);
		u32 dbg_post = get_unaligned_le32(buf + 120);
		u32 iv_cnt = get_unaligned_le32(buf + 116);

		pr_info("cyw_load: [d11-rs] psm=0x%08x->0x%08x tsf=%u->%u (delta=%uus) initvals=%u rev=%u.%u dbgst=%u->%u\n",
			get_unaligned_le32(buf + 60),
			get_unaligned_le32(buf + 64),
			tsf0, tsf1, tsf_d, iv_cnt,
			get_unaligned_le32(buf + 76),
			get_unaligned_le32(buf + 80),
			dbg_pre, dbg_post);

		if (shm_ok != 1 || amt_ok != 1)
			return -EIO;
		if (load_ucode) {
			if (state != 2 || err_code != 0 || poison_ok != 1 || rb_ok != 1 ||
			    mismatches != 0 || iv_cnt != ctx->expected_iv_cnt ||
			    dbg_pre != 3 || dbg_post != 0 || tsf_d < 490 || tsf_d > 510)
				return -EIO;
		} else {
			if (state != 1 || err_code != 3)
				return -EIO;
		}
	}
	return 0;
}

static ssize_t read_tel1(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	return simple_read_from_buffer(buf, len, ppos, g_ctx.tel1, TEL_SIZE);
}
static ssize_t read_tel2(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	return simple_read_from_buffer(buf, len, ppos, g_ctx.tel2, TEL_SIZE);
}
static ssize_t read_echo(struct file *f, char __user *buf, size_t len, loff_t *ppos)
{
	return simple_read_from_buffer(buf, len, ppos, g_ctx.echo_rx, max(0, g_ctx.echo_len));
}
static const struct file_operations tel1_fops = { .owner = THIS_MODULE, .read = read_tel1, .llseek = default_llseek };
static const struct file_operations tel2_fops = { .owner = THIS_MODULE, .read = read_tel2, .llseek = default_llseek };
static const struct file_operations echo_fops = { .owner = THIS_MODULE, .read = read_echo, .llseek = default_llseek };

static int f2_send_sdpcm(struct load_ctx *ctx, u8 *tx, u8 seq, u8 ch, const u8 *payload, size_t plen)
{
	u16 flen = (u16)(12 + plen);
	u16 faligned = (flen + 3) & ~3u;
	int err;

	memset(tx, 0, faligned);
	put_unaligned_le16(flen, tx + 0);
	put_unaligned_le16((u16)~flen, tx + 2);
	tx[4] = seq;
	tx[5] = ch;
	tx[6] = 0;
	tx[7] = 12;
	memcpy(tx + 12, payload, plen);

	err = bp_set_window(ctx, SDIO_BASE);
	if (err)
		return err;
	return sdio_writesb(ctx->func2,
			    (SDIO_BASE & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG,
			    tx, faligned);
}

static int f2_wait_tx_count(struct load_ctx *ctx, u32 target)
{
	int j, err;
	for (j = 0; j < 100; j++) {
		err = bp_rw(ctx, false, TEL_BASE, ctx->tel1, TEL_SIZE);
		if (err)
			return err;
		if (get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES) >= target)
			return 0;
		usleep_range(200, 500);
	}
	return -ETIMEDOUT;
}

static int f2_recv_sdpcm(struct load_ctx *ctx, u8 *rx, size_t read_len)
{
	int err = bp_set_window(ctx, SDIO_BASE);
	if (err)
		return err;
	return sdio_readsb(ctx->func2, rx,
			   (SDIO_BASE & SBSDIO_SB_OFT_ADDR_MASK) | SBSDIO_SB_ACCESS_2_4B_FLAG,
			   read_len);
}

static bool verify_echo_buf(const u8 *rx, u16 flen, const u8 *expected, size_t plen)
{
	return get_unaligned_le16(rx + 0) == flen &&
	       get_unaligned_le16(rx + 2) == (u16)~flen &&
	       memcmp(rx + 12, expected, plen) == 0;
}

static int run_f2_stress(struct load_ctx *ctx)
{
	u8 *tx = kzalloc(4224, GFP_KERNEL);
	u8 *rx = kzalloc(2112, GFP_KERNEL);
	u8 *pat = kzalloc(4224, GFP_KERNEL);
	u32 expected_tx = 0;
	int err, i, ok;

	if (!tx || !rx || !pat) {
		err = -ENOMEM;
		goto out_free;
	}

	err = sdio_set_block_size(ctx->func2, 64);
	if (err)
		goto out_free;
	ctx->func2->enable_timeout = 2000;
	err = sdio_enable_func(ctx->func2);
	pr_info("cyw_load: F2 enable err=%d\n", err);
	if (err)
		goto out_free;

	msleep(50);
	dump_sdio_regs(ctx, "pre-f2-test");

	if (test_mode == 1) {
		/* Deliberate fault test via real 0x199C00 Undef exception trampoline. */
		pr_info("cyw_load: sending FAULT trigger on Test channel\n");
		err = f2_send_sdpcm(ctx, tx, 1, 15, (const u8 *)"FAULT", 5);
		msleep(50);
		bp_rw(ctx, false, TEL_BASE, ctx->tel2, TEL_SIZE);
		pr_info("cyw_load: fault-test err=%d state=0x%x exc_kind=%u exc_pc=0x%x exc_lr=0x%x exc_spsr=0x%x\n",
			err,
			get_unaligned_le32(ctx->tel2 + TEL_OFF_STATE),
			get_unaligned_le32(ctx->tel2 + TEL_OFF_EXC_KIND),
			get_unaligned_le32(ctx->tel2 + TEL_OFF_EXC_PC),
			get_unaligned_le32(ctx->tel2 + TEL_OFF_EXC_LR),
			get_unaligned_le32(ctx->tel2 + TEL_OFF_EXC_SPSR));
		err = (get_unaligned_le32(ctx->tel2 + TEL_OFF_STATE) == 0xFA17 &&
		       get_unaligned_le32(ctx->tel2 + TEL_OFF_EXC_KIND) == 1) ? 0 : -EIO;
		goto out_dis;
	}

	/* 1) 1024 sequential echoes (64 full wraps of the 16-entry DMA64 ring). */
	ok = 0;
	for (i = 0; i < 1024; i++) {
		char msg[48];
		int mlen = snprintf(msg, sizeof(msg), "seq-%04d-pi5-rust", i);
		u16 flen = (u16)(12 + mlen);

		err = f2_send_sdpcm(ctx, tx, (u8)i, 2, (const u8 *)msg, mlen);
		if (err) {
			pr_err("cyw_load: seq tx[%d] err=%d\n", i, err);
			goto out_dis;
		}
		expected_tx++;
		err = f2_wait_tx_count(ctx, expected_tx);
		if (err) {
			pr_err("cyw_load: seq wait[%d] timeout (expected=%u)\n", i, expected_tx);
			goto out_dis;
		}
		err = f2_recv_sdpcm(ctx, rx, 64);
		if (err || !verify_echo_buf(rx, flen, (const u8 *)msg, mlen)) {
			pr_err("cyw_load: seq echo[%d] FAIL err=%d len=%u\n",
			       i, err, get_unaligned_le16(rx));
			err = -EIO;
			goto out_dis;
		}
		ok++;
	}
	pr_info("cyw_load: TEST1 sequential 1024/1024 PASS (ok=%d)\n", ok);

	/* 2) Fill the TX ring back-to-back without reading, then drain it in order. */
	for (i = 0; i < TX_RING_FRAMES; i++) {
		char msg[32];
		int mlen = snprintf(msg, sizeof(msg), "burst-%02d-ok", i);
		err = f2_send_sdpcm(ctx, tx, (u8)(i + 1), 2, (const u8 *)msg, mlen);
		if (err) {
			pr_err("cyw_load: burst tx[%d] err=%d\n", i, err);
			goto out_dis;
		}
		expected_tx++;
	}
	err = f2_wait_tx_count(ctx, expected_tx);
	if (err) {
		pr_err("cyw_load: burst wait timeout (tx_cnt=%u expected=%u)\n",
		       get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES), expected_tx);
		goto out_dis;
	}
	for (i = 0; i < TX_RING_FRAMES; i++) {
		char msg[32];
		int mlen = snprintf(msg, sizeof(msg), "burst-%02d-ok", i);
		u16 flen = (u16)(12 + mlen);
		err = f2_recv_sdpcm(ctx, rx, 64);
		if (err || !verify_echo_buf(rx, flen, (const u8 *)msg, mlen)) {
			pr_err("cyw_load: burst echo[%d] FAIL err=%d len=%u\n",
			       i, err, get_unaligned_le16(rx));
			err = -EIO;
			goto out_dis;
		}
	}
	pr_info("cyw_load: TEST2 burst %d/%d PASS\n", i, TX_RING_FRAMES);

	/* 2b) Burst of BURST_FRAMES frames (more than the ring holds) exercising TX backpressure.
	 * Send all without reading; firmware must fill the TX ring and
	 * pause cleanly without dropping or overwriting, then drain all in order. */
	{
		u32 base_tx = expected_tx;
		for (i = 0; i < BURST_FRAMES; i++) {
			char msg[32];
			int mlen = snprintf(msg, sizeof(msg), "bp-%02d-backpressure", i);
			err = f2_send_sdpcm(ctx, tx, (u8)(i + 1), 2, (const u8 *)msg, mlen);
			if (err) {
				pr_err("cyw_load: bp tx[%d] err=%d\n", i, err);
				goto out_dis;
			}
			expected_tx++;
		}
		err = f2_wait_tx_count(ctx, base_tx + TX_RING_FRAMES);
		if (err) {
			pr_err("cyw_load: bp initial fill timeout (tx_cnt=%u)\n",
			       get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES));
			goto out_dis;
		}
		msleep(30);
		err = bp_rw(ctx, false, TEL_BASE, ctx->tel1, TEL_SIZE);
		if (err)
			goto out_dis;
		if (get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES) != base_tx + TX_RING_FRAMES) {
			pr_err("cyw_load: queue did not stop when full (tx_cnt=%u)\n",
			       get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES));
			err = -EIO;
			goto out_dis;
		}
		pr_info("cyw_load: TEST2b backpressure paused cleanly at tx_cnt=%u (base=%u, +%d)\n",
			get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES), base_tx, TX_RING_FRAMES);
		for (i = 0; i < BURST_FRAMES; i++) {
			char msg[32];
			int mlen = snprintf(msg, sizeof(msg), "bp-%02d-backpressure", i);
			u16 flen = (u16)(12 + mlen);
			err = f2_wait_tx_count(ctx, base_tx + (u32)i + 1);
			if (err) {
				pr_err("cyw_load: bp drain wait[%d] timeout (tx_cnt=%u)\n",
				       i, get_unaligned_le32(ctx->tel1 + TEL_OFF_TX_FRAMES));
				goto out_dis;
			}
			err = f2_recv_sdpcm(ctx, rx, 64);
			if (err || !verify_echo_buf(rx, flen, (const u8 *)msg, mlen)) {
				pr_err("cyw_load: bp echo[%d] FAIL err=%d len=%u\n",
				       i, err, get_unaligned_le16(rx));
				err = -EIO;
				goto out_dis;
			}
		}
	}
	pr_info("cyw_load: TEST2b burst-%d backpressure PASS\n", BURST_FRAMES);

	/* 3) Max single-descriptor payload (2028 B -> 2040 B SDPCM). */
	for (i = 0; i < 2028; i++)
		pat[i] = (u8)(i * 37 + 0x5A);
	err = f2_send_sdpcm(ctx, tx, 0x33, 2, pat, 2028);
	if (err)
		goto out_dis;
	expected_tx++;
	err = f2_wait_tx_count(ctx, expected_tx);
	if (err) {
		pr_err("cyw_load: max-payload wait timeout\n");
		goto out_dis;
	}
	err = f2_recv_sdpcm(ctx, rx, 2040);
	if (err || !verify_echo_buf(rx, 2040, pat, 2028)) {
		pr_err("cyw_load: max-payload FAIL err=%d len=%u\n", err, get_unaligned_le16(rx));
		err = -EIO;
		goto out_dis;
	}
	pr_info("cyw_load: TEST3 max-payload 2028B (2040B SDPCM) PASS\n");

	/* 4) Oversize >4 KB frame (4100 B payload -> 4112 B SDPCM -> 3 descriptors): must drop cleanly. */
	for (i = 0; i < 4100; i++)
		pat[i] = 0xCC;
	{
		u32 errs_before = get_unaligned_le32(ctx->tel1 + TEL_OFF_RX_ERRORS);
		u32 drop_before = get_unaligned_le32(ctx->tel1 + TEL_OFF_RX_DROPPED);
		u32 errs_after, drop_after;

		err = f2_send_sdpcm(ctx, tx, 0x44, 2, pat, 4100);
		if (err)
			goto out_dis;
		msleep(30);
		bp_rw(ctx, false, TEL_BASE, ctx->tel1, TEL_SIZE);
		errs_after = get_unaligned_le32(ctx->tel1 + TEL_OFF_RX_ERRORS);
		drop_after = get_unaligned_le32(ctx->tel1 + TEL_OFF_RX_DROPPED);
		pr_info("cyw_load: TEST4 oversize-4100B errs %u->%u drops %u->%u\n",
			errs_before, errs_after, drop_before, drop_after);
		/* One frame, one error, even though it fills three buffers. */
		if (errs_after != errs_before + 1 || drop_after != drop_before) {
			pr_err("cyw_load: 3-desc oversize was not dropped as one frame\n");
			err = -EIO;
			goto out_dis;
		}
	}

	/* 5) Recovery echo right after oversize multi-descriptor drop. */
	{
		const char *rec = "after-oversize-ok";
		size_t rlen = strlen(rec);
		err = f2_send_sdpcm(ctx, tx, 0x55, 2, (const u8 *)rec, rlen);
		if (err)
			goto out_dis;
		expected_tx++;
		err = f2_wait_tx_count(ctx, expected_tx);
		if (err) {
			pr_err("cyw_load: recovery wait timeout\n");
			goto out_dis;
		}
		err = f2_recv_sdpcm(ctx, rx, 64);
		if (err || !verify_echo_buf(rx, (u16)(12 + rlen), (const u8 *)rec, rlen)) {
			pr_err("cyw_load: recovery echo FAIL err=%d\n", err);
			err = -EIO;
			goto out_dis;
		}
		memcpy(ctx->echo_rx, rx, 64);
		ctx->echo_len = 64;
	}
	pr_info("cyw_load: TEST5 post-oversize recovery echo PASS\n");
	dump_sdio_regs(ctx, "after-f2");
	err = 0;

out_dis:
	sdio_disable_func(ctx->func2);
out_free:
	kfree(tx);
	kfree(rx);
	kfree(pat);
	return err;
}

static int start_bare(struct load_ctx *ctx)
{
	const struct firmware *fw = NULL;
	u8 clk = 0;
	u32 chipid, erom, rstvec, vec_rb;
	int err, test_err, tx_err = 0, i;

	err = request_firmware(&fw, fw_name, &ctx->func1->dev);
	if (err) {
		pr_err("cyw_load: request_firmware(%s) err=%d\n", fw_name, err);
		return err;
	}
	if (fw->size < 4 || fw->size > (DMA_RING_BASE - RAM_BASE)) {
		pr_err("cyw_load: invalid fw size %zu\n", fw->size);
		release_firmware(fw);
		return -EINVAL;
	}

	sdio_claim_host(ctx->func1);
	err = sdio_set_block_size(ctx->func1, 64);
	if (err)
		goto err_rel;
	err = sdio_enable_func(ctx->func1);
	if (err)
		goto err_rel;

	sdio_writeb(ctx->func1, SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_ALP_AVAIL_REQ, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(ctx->func1, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if (clk & SBSDIO_ALP_AVAIL)
			break;
		msleep(10);
	}
	if (err || !(clk & SBSDIO_ALP_AVAIL)) {
		pr_err("cyw_load: ALP clock timeout clk=0x%02x err=%d\n", clk, err);
		err = err ? err : -ETIMEDOUT;
		goto err_dis;
	}

	/* Keep the crystal clock on, or backplane reads stall on a cold chip. */
	sdio_writeb(ctx->func1, SBSDIO_FORCE_HW_CLKREQ_OFF | SBSDIO_FORCE_ALP, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	if (err) {
		pr_err("cyw_load: force ALP clock err=%d\n", err);
		goto err_dis;
	}
	udelay(65);
	sdio_writeb(ctx->func1, 0, SBSDIO_FUNC1_SDIOPULLUP, NULL);

	chipid = bp_read32(ctx, CC_BASE, &err);
	if (!err)
		erom = bp_read32(ctx, CC_EROMPTR, &err);
	if (err) {
		pr_err("cyw_load: backplane read err=%d\n", err);
		goto err_dis;
	}
	find_wraps(ctx, erom);
	pr_info("cyw_load: chipid=0x%08x erom=0x%08x cr4_wrap=0x%08x d11_wrap=0x%08x fw_size=%zu\n",
		chipid, erom, ctx->cr4_wrap, ctx->d11_wrap, fw->size);
	if (!ctx->cr4_wrap) {
		err = -ENODEV;
		goto err_dis;
	}

	dump_sdio_regs(ctx, "stock-pre");
	dump_d11_regs(ctx, "stock-pre");
	err = hold_passive(ctx);
	if (err) {
		pr_err("cyw_load: hold_passive err=%d\n", err);
		goto err_dis;
	}
	{
		u8 *zeros = kzalloc(TEL_SIZE, GFP_KERNEL);
		if (!zeros) {
			err = -ENOMEM;
			goto err_dis;
		}
		err = bp_rw(ctx, true, TEL_BASE, zeros, TEL_SIZE);
		if (!err)
			err = bp_rw(ctx, true, D11_REP_BASE, zeros, D11_REP_SIZE);
		if (!err)
			err = bp_rw(ctx, true, PHY_REP_BASE, zeros, PHY_REP_SIZE);
		if (!err)
			err = bp_rw(ctx, true, RX_REP_BASE, zeros, RX_REP_SIZE);
		if (!err)
			err = bp_rw(ctx, true, TX_REP_BASE, zeros, TX_REP_SIZE);
		kfree(zeros);
		if (err)
			goto err_dis;
	}
	err = stage_ucode_if_present(ctx);
	if (err) {
		pr_err("cyw_load: stage_ucode_if_present err=%d\n", err);
		goto err_dis;
	}

	err = bp_rw(ctx, true, RAM_BASE, (u8 *)fw->data, fw->size);
	if (err) {
		pr_err("cyw_load: upload RAM err=%d\n", err);
		goto err_dis;
	}
	rstvec = get_unaligned_le32(fw->data);
	err = bp_write32(ctx, 0x00000000u, rstvec);
	if (err) {
		pr_err("cyw_load: rstvec write err=%d\n", err);
		goto err_dis;
	}
	vec_rb = bp_read32(ctx, 0x00000000u, &err);
	if (err || vec_rb != rstvec) {
		pr_err("cyw_load: rstvec mismatch wrote=0x%08x read=0x%08x err=%d\n", rstvec, vec_rb, err);
		err = err ? err : -EIO;
		goto err_dis;
	}

	release_cr4_reset(ctx);

	/* A cold chip only has the crystal clock. The firmware starts the PLL. */
	sdio_writeb(ctx->func1, SBSDIO_HT_AVAIL_REQ, SBSDIO_FUNC1_CHIPCLKCSR, &err);
	for (i = 0; i < 50 && !err; i++) {
		clk = sdio_readb(ctx->func1, SBSDIO_FUNC1_CHIPCLKCSR, &err);
		if ((clk & (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL)) == (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL))
			break;
		msleep(10);
	}
	if (err || ((clk & (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL)) != (SBSDIO_HT_AVAIL | SBSDIO_ALP_AVAIL))) {
		pr_err("cyw_load: HT clock timeout clk=0x%02x err=%d\n", clk, err);
		err = err ? err : -ETIMEDOUT;
		goto err_halt;
	}

	{
		int d11_err = wait_and_check_d11_report(ctx);
		int phy_err = d11_err ? 0 : wait_and_check_phy_report(ctx);
		int rx_err = (d11_err || phy_err) ? 0 : wait_and_check_rx_report(ctx);

		/* Depends on an access point in range, so the SDIO suite runs either way. */
		if (!d11_err && !phy_err && !rx_err)
			tx_err = wait_and_check_tx_report(ctx);
		err = bp_rw(ctx, false, TEL_BASE, ctx->tel1, TEL_SIZE);
		pr_info("cyw_load: pre-f2 tel1 err=%d magic=%.8s ver=%u state=0x%x sctlr=0x%08x beat=%u is=0x%08x exc=%u pc=0x%x lr=0x%x spsr=0x%x dfsr=0x%x dfar=0x%x\n",
			err, ctx->tel1,
			get_unaligned_le32(ctx->tel1 + TEL_OFF_VER),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_STATE),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_SCTLR),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_BEAT),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_INTSTATUS),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_EXC_KIND),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_EXC_PC),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_EXC_LR),
			get_unaligned_le32(ctx->tel1 + TEL_OFF_EXC_SPSR),
			get_unaligned_le32(ctx->tel1 + 392),
			get_unaligned_le32(ctx->tel1 + 396));
		if (err || memcmp(ctx->tel1, "CYW43RS1", 8) != 0) {
			err = -EIO;
			goto err_halt;
		}
		if (d11_err || phy_err || rx_err) {
			pr_err("cyw_load: D11/PHY/RX verification failed (d11=%d phy=%d rx=%d)\n",
			       d11_err, phy_err, rx_err);
			err = d11_err ?: phy_err ?: rx_err;
			goto err_halt;
		}
	}

	test_err = run_f2_stress(ctx);
	msleep(100);
	bp_rw(ctx, false, TEL_BASE, ctx->tel2, TEL_SIZE);
	pr_info("cyw_load: tel2a state=0x%x beat=%u is=0x%08x rx=%u tx=%u err=%u drop=%u dma_err=%u\n",
		get_unaligned_le32(ctx->tel2 + TEL_OFF_STATE),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_BEAT),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_INTSTATUS),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_FRAMES),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_TX_FRAMES),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_ERRORS),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_DROPPED),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_DMA_ERRS));
	msleep(100);
	bp_rw(ctx, false, TEL_BASE, ctx->tel2, TEL_SIZE);
	pr_info("cyw_load: tel2b state=0x%x beat=%u is=0x%08x rx=%u tx=%u err=%u drop=%u dma_err=%u\n",
		get_unaligned_le32(ctx->tel2 + TEL_OFF_STATE),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_BEAT),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_INTSTATUS),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_FRAMES),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_TX_FRAMES),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_ERRORS),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_RX_DROPPED),
		get_unaligned_le32(ctx->tel2 + TEL_OFF_DMA_ERRS));

	sdio_release_host(ctx->func1);
	release_firmware(fw);
	return test_err ?: tx_err;

err_halt:
	/* Stop the CPU and the D11 core while the backplane is still reachable. */
	hold_passive(ctx);
err_dis:
	sdio_disable_func(ctx->func1);
	/* The backplane is out of reach now, so load_remove() must not use it. */
	ctx->cr4_wrap = 0;
err_rel:
	sdio_release_host(ctx->func1);
	release_firmware(fw);
	return err;
}

static int load_probe(struct sdio_func *func, const struct sdio_device_id *id)
{
	if (func->num == 1) {
		g_ctx.func1 = func;
		g_ctx.sbwad = 0xFFFFFFFFu;
		g_ctx.tel1 = kzalloc(TEL_SIZE, GFP_KERNEL);
		g_ctx.tel2 = kzalloc(TEL_SIZE, GFP_KERNEL);
		g_ctx.echo_rx = kzalloc(256, GFP_KERNEL);
		if (!g_ctx.tel1 || !g_ctx.tel2 || !g_ctx.echo_rx) {
			kfree(g_ctx.tel1);
			kfree(g_ctx.tel2);
			kfree(g_ctx.echo_rx);
			memset(&g_ctx, 0, sizeof(g_ctx));
			return -ENOMEM;
		}
		g_ctx.dir = debugfs_create_dir("cyw43455_load", NULL);
		if (!IS_ERR_OR_NULL(g_ctx.dir)) {
			debugfs_create_file("tel1", 0400, g_ctx.dir, NULL, &tel1_fops);
			debugfs_create_file("tel2", 0400, g_ctx.dir, NULL, &tel2_fops);
			debugfs_create_file("echo", 0400, g_ctx.dir, NULL, &echo_fops);
		}
		sdio_set_drvdata(func, &g_ctx);
		return 0;
	}
	if (func->num == 2) {
		g_ctx.func2 = func;
		sdio_set_drvdata(func, &g_ctx);
		if (g_ctx.func1)
			return start_bare(&g_ctx);
		return 0;
	}
	return -ENODEV;
}

static void load_remove(struct sdio_func *func)
{
	if (func->num == 1) {
		debugfs_remove_recursive(g_ctx.dir);
		sdio_claim_host(func);
		if (g_ctx.cr4_wrap)
			hold_passive(&g_ctx);
		sdio_disable_func(func);
		sdio_release_host(func);
		kfree(g_ctx.tel1);
		kfree(g_ctx.tel2);
		kfree(g_ctx.echo_rx);
		memset(&g_ctx, 0, sizeof(g_ctx));
		pr_info("cyw_load: removed\n");
	}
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
MODULE_DESCRIPTION("CYW43455 SDIO bare-metal firmware loader & F2 DMA64 stress test");
