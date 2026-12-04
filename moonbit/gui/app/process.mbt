///|
#borrow(data)
extern "C" fn oqs_start(data : Bytes, len : Int32) -> Int32 = "oqs_start"

///|
extern "C" fn oqs_read(handle : Int32) -> Bytes = "oqs_read"

///|
extern "C" fn oqs_poll(handle : Int32) -> Int32 = "oqs_poll"

///|
extern "C" fn oqs_finish(handle : Int32) = "oqs_finish"

///|
#borrow(data)
extern "C" fn oqs_input(handle : Int32, data : Bytes, len : Int32) -> Int32 = "oqs_input"

///|
extern "C" fn oqs_stop(handle : Int32) = "oqs_stop"

///|
#borrow(data)
extern "C" fn oqs_log_stdout(data : Bytes, len : Int32) = "oqs_log_stdout"

///|
fn command_args(cli : String, args : Array[String]) -> Bytes? {
  let bytes : Array[Byte] = []
  for arg in [cli] + args {
    let encoded = @utf8.encode(arg)
    if encoded.is_empty() {
      return None
    }
    for byte in encoded {
      if byte == b'\x00' {
        return None
      }
      bytes.push(byte)
    }
    bytes.push(b'\x00')
  }
  Some(Bytes::from_array(bytes))
}
