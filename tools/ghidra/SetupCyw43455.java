// Pre-analysis setup for CYW43455 / BCM43455C0 firmware 7.45.265 (28bca26 CY).
// Run after importing out/rom_patched.bin at 0x00000000 (ARM:LE:32:v7).
//@category CYW43455

import java.io.File;
import java.io.FileInputStream;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import java.math.BigInteger;

public class SetupCyw43455 extends GhidraScript {
    private static final long RAM_START = 0x00198000L;
    private static final long RAM_SIZE  = 0x000C8000L;
    private static final long FP_CONFIG = 0x00199000L;
    private static final long FP_END    = 0x00199BF4L;
    private static final long UCODE     = 0x0021F24CL;
    private static final long TMPL      = 0x0022C1F4L;
    private static final long RECLAIM   = 0x0022CAD4L;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("Expected path to cyfmac43455-sdio-standard.bin");
        }
        File fwFile = new File(args[0]);
        byte[] fwBytes = new byte[(int) fwFile.length()];
        try (FileInputStream fis = new FileInputStream(fwFile)) {
            int off = 0;
            while (off < fwBytes.length) {
                int n = fis.read(fwBytes, off, fwBytes.length - off);
                if (n < 0) break;
                off += n;
            }
        }

        Memory mem = currentProgram.getMemory();
        Address ramAddr = toAddr(RAM_START);

        // Configure ROM block permissions
        MemoryBlock rom = mem.getBlock(toAddr(0));
        if (rom != null) {
            rom.setName("ROM");
            rom.setRead(true);
            rom.setWrite(false);
            rom.setExecute(true);
        }

        // Create RAM block with full 800 KiB backing and copy firmware image into start.
        if (mem.getBlock(ramAddr) == null) {
            MemoryBlock ram = mem.createInitializedBlock("RAM", ramAddr, RAM_SIZE, (byte) 0, monitor, false);
            ram.setRead(true);
            ram.setWrite(true);
            ram.setExecute(true);
            mem.setBytes(ramAddr, fwBytes);
        }

        // Split non-code regions inside RAM and clear execute permission.
        splitNonExec(mem, FP_CONFIG, "FP_CONFIG");
        splitExec(mem, FP_END, "RAM_TEXT");
        splitNonExec(mem, UCODE, "UCODE");
        splitNonExec(mem, TMPL, "TEMPLATERAM");
        splitExec(mem, RECLAIM, "RAM_FREE");

        // Uninitialized MMIO window covering ChipCommon / D11 / ARMCR4 / SDIO cores.
        Address mmioAddr = toAddr(0x18000000L);
        if (mem.getBlock(mmioAddr) == null) {
            MemoryBlock mmio = mem.createUninitializedBlock("MMIO", mmioAddr, 0x00020000L, false);
            mmio.setRead(true);
            mmio.setWrite(true);
            mmio.setExecute(false);
            mmio.setVolatile(true);
        }

        // Set Thumb-2 (TMode=1) default across ROM and executable RAM.
        ProgramContext ctx = currentProgram.getProgramContext();
        Register tmode = ctx.getRegister("TMode");
        if (tmode != null) {
            RegisterValue thumb = new RegisterValue(tmode, BigInteger.ONE);
            ctx.setRegisterValue(toAddr(0x00000000L), toAddr(0x000ADFFFL), thumb);
            ctx.setRegisterValue(toAddr(RAM_START), toAddr(FP_CONFIG - 1), thumb);
            ctx.setRegisterValue(toAddr(FP_END), toAddr(UCODE - 1), thumb);
        }

        // Seed verified anchor symbols for 7.45.265 (28bca26 CY).
        label(0x00000000L, "rom_reset_vec", true);
        label(0x00198000L, "ram_reset_vec", true);
        label(0x00198800L, "fp_data_base", false);
        label(0x00199000L, "fp_config_origbase", false);
        label(0x00199BF4L, "fp_config_origend", false);
        label(0x0019A3D8L, "hndrte_reclaim_0_end_ptr", false);
        label(0x001A2B74L, "fw_time_ptr", false);
        label(0x001A2B78L, "fw_version_ptr_1", false);
        label(0x001A2B84L, "fw_date_ptr", false);
        label(0x00200D10L, "fp_data_end_ptr", false);
        label(0x002025ECL, "fw_version_ptr_2", false);
        label(0x00202D80L, "fp_config_end_ptr_1", false);
        label(0x00202D84L, "fp_config_base_ptr_1", false);
        label(0x00203004L, "fp_config_end_ptr_2", false);
        label(0x00203008L, "fp_config_base_ptr_2", false);
        label(0x002040B8L, "fw_version_ptr_3", false);
        label(0x0020ACCCL, "fw_version_ptr_4", false);
        label(0x0020EF78L, "wlc_ucode_write_bl_hook", false);
        label(0x0021F0E0L, "template_ram_start_ptr", false);
        label(0x0021F24CL, "ucode_start", false);
        label(0x00228AD4L, "nexmon_patch_start", false);
        label(0x0022C1F4L, "template_ram_start", false);
        label(0x0022CAD4L, "hndrte_reclaim_0_end", false);
        label(0x18000000L, "chipcommon_base", false);

        // Seed initial disassembly at ROM/RAM vector starts and known hook.
        disassemble(toAddr(0x00000000L));
        disassemble(toAddr(0x00198000L));
        disassemble(toAddr(0x0020EF78L));
    }

    private void splitNonExec(Memory mem, long addr, String name) throws Exception {
        Address a = toAddr(addr);
        MemoryBlock b = mem.getBlock(a);
        if (b != null && !b.getStart().equals(a)) {
            mem.split(b, a);
        }
        MemoryBlock nb = mem.getBlock(a);
        if (nb != null) {
            nb.setName(name);
            nb.setExecute(false);
        }
    }

    private void splitExec(Memory mem, long addr, String name) throws Exception {
        Address a = toAddr(addr);
        MemoryBlock b = mem.getBlock(a);
        if (b != null && !b.getStart().equals(a)) {
            mem.split(b, a);
        }
        MemoryBlock nb = mem.getBlock(a);
        if (nb != null) {
            nb.setName(name);
            nb.setExecute(true);
        }
    }

    private void label(long addr, String name, boolean entry) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        st.createLabel(a, name, SourceType.USER_DEFINED);
        if (entry) {
            st.addExternalEntryPoint(a);
        }
    }
}
