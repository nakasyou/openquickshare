// Extract functions referencing selected protocol strings in a previously analyzed EXE.
// @category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExtractReferences extends GhidraScript {
    public void run() throws Exception {
        String[] needles = getScriptArgs();
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        HashSet<Address> seen = new HashSet<>();
        for (String needle : needles) {
            byte[] pattern = needle.getBytes(StandardCharsets.US_ASCII);
            Address pos = currentProgram.getMinAddress();
            while ((pos = currentProgram.getMemory().findBytes(pos, pattern, null, true, monitor)) != null) {
                println("STRING " + needle + " @ " + pos);
                for (Reference ref : getReferencesTo(pos)) {
                    Function fn = getFunctionContaining(ref.getFromAddress());
                    if (fn != null && seen.add(fn.getEntryPoint())) {
                        println("FUNCTION " + fn.getName() + " @ " + fn.getEntryPoint());
                        DecompileResults result = decompiler.decompileFunction(fn, 45, monitor);
                        if (result.decompileCompleted()) println(result.getDecompiledFunction().getC());
                        else println("DECOMPILE FAILED: " + result.getErrorMessage());
                    }
                }
                pos = pos.add(1);
            }
        }
        decompiler.dispose();
    }
}
