// FindCryptConstants.java — Ghidra script to scan for known cryptographic constants
// Run via: run_script(project, program, open("scripts/FindCryptConstants.java").read())
//
// Scans all defined data and immediate values in instructions for known crypto constants.
// Reports the algorithm, address, and matching constant for each hit.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.address.*;
import ghidra.program.model.scalar.Scalar;

import java.util.*;

public class FindCryptConstants extends GhidraScript {

    // Known crypto constants: name -> array of 4-byte values to search for
    // We search for the first few words of each table — enough to be distinctive
    private static final Map<String, long[]> CRYPTO_CONSTANTS = new LinkedHashMap<>();

    static {
        // SHA-256 initial hash values (H0..H7)
        CRYPTO_CONSTANTS.put("SHA-256 (H init)", new long[]{
            0x6a09e667L, 0xbb67ae85L, 0x3c6ef372L, 0xa54ff53aL
        });

        // SHA-256 round constants (first 8 of K[])
        CRYPTO_CONSTANTS.put("SHA-256 (K table)", new long[]{
            0x428a2f98L, 0x71374491L, 0xb5c0fbcfL, 0xe9b5dba5L
        });

        // SHA-1 initial hash values
        CRYPTO_CONSTANTS.put("SHA-1 (H init)", new long[]{
            0x67452301L, 0xefcdab89L, 0x98badcfeL, 0x10325476L
        });

        // MD5 T table (first 4 values)
        CRYPTO_CONSTANTS.put("MD5 (T table)", new long[]{
            0xd76aa478L, 0xe8c7b756L, 0x242070dbL, 0xc1bdceeeL
        });

        // AES forward S-box (first 16 bytes as 4 x 32-bit LE)
        CRYPTO_CONSTANTS.put("AES (S-box)", new long[]{
            0x7b777c63L, 0xc56f6bf2L, 0x2b670130L, 0x76abd7feL
        });

        // AES inverse S-box (first 4 words)
        CRYPTO_CONSTANTS.put("AES (Inv S-box)", new long[]{
            0x50a7f451L, 0x5365417eL, 0xc3a4171aL, 0x965e273aL
        });

        // AES RCON
        CRYPTO_CONSTANTS.put("AES (RCON)", new long[]{
            0x01000000L, 0x02000000L, 0x04000000L, 0x08000000L
        });

        // Blowfish P-array (first 4 values)
        CRYPTO_CONSTANTS.put("Blowfish (P-array)", new long[]{
            0x243f6a88L, 0x85a308d3L, 0x13198a2eL, 0x03707344L
        });

        // CRC32 table (first 4 values, polynomial 0xEDB88320)
        CRYPTO_CONSTANTS.put("CRC32 (table)", new long[]{
            0x00000000L, 0x77073096L, 0xee0e612cL, 0x990951baL
        });

        // CAST5 S-box 1 (first 4)
        CRYPTO_CONSTANTS.put("CAST5 (S-box 1)", new long[]{
            0x30fb40d4L, 0x9fa0ff0bL, 0x6beccd2fL, 0x3f258c7aL
        });

        // DES initial permutation related (PC1 key)
        CRYPTO_CONSTANTS.put("DES (magic)", new long[]{
            0x00000000L, 0x00000001L, 0x00000100L, 0x00000101L
        });

        // Whirlpool (first 4 words of C0)
        CRYPTO_CONSTANTS.put("Whirlpool (C0)", new long[]{
            0x18186018L, 0x23238c23L, 0xc6c63fc6L, 0xe8e887e8L
        });

        // ChaCha20/Salsa20 "expand 32-byte k" as 4 LE words
        CRYPTO_CONSTANTS.put("ChaCha20/Salsa20 (sigma)", new long[]{
            0x61707865L, 0x3320646eL, 0x79622d32L, 0x6b206574L
        });

        // RSA/well-known primes — Fermat numbers
        CRYPTO_CONSTANTS.put("RSA (e=65537)", new long[]{
            0x00010001L
        });

        // ECDSA P-256 prime (first word, big-endian)
        CRYPTO_CONSTANTS.put("P-256 (prime, partial)", new long[]{
            0xFFFFFFFF00000001L
        });
    }

    @Override
    public void run() throws Exception {
        println("=== FindCryptConstants: Scanning for known cryptographic constants ===");
        println("");

        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        int totalHits = 0;

        // Method 1: Scan memory for byte sequences
        println("--- Scanning memory for constant byte patterns ---");
        for (Map.Entry<String, long[]> entry : CRYPTO_CONSTANTS.entrySet()) {
            String name = entry.getKey();
            long[] constants = entry.getValue();

            if (constants.length < 1) continue;

            // Build search bytes (little-endian 32-bit)
            byte[] searchBytes = new byte[constants.length * 4];
            for (int i = 0; i < constants.length; i++) {
                long val = constants[i];
                searchBytes[i * 4]     = (byte)(val & 0xFF);
                searchBytes[i * 4 + 1] = (byte)((val >> 8) & 0xFF);
                searchBytes[i * 4 + 2] = (byte)((val >> 16) & 0xFF);
                searchBytes[i * 4 + 3] = (byte)((val >> 24) & 0xFF);
            }

            // Search LE
            Address found = memory.findBytes(currentProgram.getMinAddress(),
                currentProgram.getMaxAddress(), searchBytes, null, true, monitor);
            if (found != null) {
                Function func = currentProgram.getFunctionManager().getFunctionContaining(found);
                String ctx = (func != null) ? " in " + func.getName() : "";
                println(String.format("FOUND: %-30s at %s%s  (LE)", name, found, ctx));
                totalHits++;
            }

            // Also search big-endian
            byte[] searchBytesBE = new byte[constants.length * 4];
            for (int i = 0; i < constants.length; i++) {
                long val = constants[i];
                searchBytesBE[i * 4]     = (byte)((val >> 24) & 0xFF);
                searchBytesBE[i * 4 + 1] = (byte)((val >> 16) & 0xFF);
                searchBytesBE[i * 4 + 2] = (byte)((val >> 8) & 0xFF);
                searchBytesBE[i * 4 + 3] = (byte)(val & 0xFF);
            }

            found = memory.findBytes(currentProgram.getMinAddress(),
                currentProgram.getMaxAddress(), searchBytesBE, null, true, monitor);
            if (found != null) {
                Function func = currentProgram.getFunctionManager().getFunctionContaining(found);
                String ctx = (func != null) ? " in " + func.getName() : "";
                println(String.format("FOUND: %-30s at %s%s  (BE)", name, found, ctx));
                totalHits++;
            }
        }

        // Method 2: Scan instruction immediates for individual constants
        println("");
        println("--- Scanning instruction immediates ---");
        Set<Long> interestingValues = new HashSet<>();
        for (long[] vals : CRYPTO_CONSTANTS.values()) {
            for (long v : vals) {
                if (v > 0xFF) interestingValues.add(v); // skip trivial small values
            }
        }

        InstructionIterator instrIter = listing.getInstructions(true);
        Map<Long, List<String>> immediateHits = new LinkedHashMap<>();

        while (instrIter.hasNext() && !monitor.isCancelled()) {
            Instruction instr = instrIter.next();
            for (int i = 0; i < instr.getNumOperands(); i++) {
                Object[] opObjects = instr.getOpObjects(i);
                for (Object obj : opObjects) {
                    if (obj instanceof Scalar) {
                        long val = ((Scalar) obj).getUnsignedValue();
                        if (interestingValues.contains(val)) {
                            String loc = instr.getAddress().toString();
                            Function func = currentProgram.getFunctionManager()
                                .getFunctionContaining(instr.getAddress());
                            String ctx = (func != null) ? " in " + func.getName() : "";
                            immediateHits.computeIfAbsent(val, k -> new ArrayList<>())
                                .add(loc + ctx);
                        }
                    }
                }
            }
        }

        // Map values back to algorithm names
        for (Map.Entry<Long, List<String>> hit : immediateHits.entrySet()) {
            long val = hit.getKey();
            String algoName = "Unknown";
            for (Map.Entry<String, long[]> entry : CRYPTO_CONSTANTS.entrySet()) {
                for (long v : entry.getValue()) {
                    if (v == val) { algoName = entry.getKey(); break; }
                }
            }
            for (String loc : hit.getValue()) {
                println(String.format("IMMEDIATE: 0x%08X  %-30s  at %s", val, algoName, loc));
                totalHits++;
            }
        }

        println("");
        println(String.format("=== Scan complete: %d crypto constant(s) found ===", totalHits));
    }
}
