///|
/// Parse a positive timeout in seconds into milliseconds.
pub fn parse_timeout_seconds(value : String) -> Result[Int32, String] {
  let seconds = @string.parse_double(value[:]) catch {
    _ => return Err("invalid timeout")
  }
  if seconds != seconds || seconds < 0.001 || seconds > 600.0 {
    return Err("timeout must be between 0.001 and 600 seconds")
  }
  Ok((seconds * 1000.0).to_int())
}
