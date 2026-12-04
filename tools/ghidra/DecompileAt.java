// @category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DecompileAt extends GhidraScript {
 public void run() throws Exception {
  DecompInterface d=new DecompInterface(); d.openProgram(currentProgram);
  for(String arg:getScriptArgs()) {
   Address a=toAddr(arg); Function f=getFunctionContaining(a);
   if(f==null) {println("NO FUNCTION "+a); continue;}
   println("FUNCTION "+f.getName()+" "+f.getEntryPoint());
   DecompileResults r=d.decompileFunction(f,90,monitor);
   if(r.decompileCompleted()) println(r.getDecompiledFunction().getC());
   else println("FAILED "+r.getErrorMessage());
  } d.dispose();
 }
}
