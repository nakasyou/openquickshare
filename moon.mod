// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// To add a dependency, run this command in your terminal:
//   moon add moonbitlang/x
//
// Or manually declare it in `import`, for example:
// import {
//   "moonbitlang/x@0.4.6",
// }

name = "nakasyou/openquickshare"

version = "0.1.0"

readme = "README.mbt.md"

repository = ""

license = "MIT"

keywords = [ ]

preferred_target = "native"

description = "Linux Quick Share client implementation in MoonBit"

import {
  "cc06b/mooncry@0.95.0",
  "moonbitstack/mooncrypt@0.4.0",
  "moonbitstack/moonseed@0.1.0",
  "moonbitlang/async@0.22.11",
  "moonbitstack/moonbase@0.4.0",
  "PaiGack/moonbitqrcode@0.1.0",
  "conglinyizhi/moondbus@0.1.6",
}
