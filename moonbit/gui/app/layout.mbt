///|
#derive(Eq)
priv enum LayoutMode {
  Compact
  Standard
  Wide
}

///|
priv struct Layout {
  mode : LayoutMode
  width : Double
  main : Double
  activity : Double
}

///|
let column_gap : Double = 16.0

///|
let card_padding : Double = 18.0

///|
fn responsive_layout(width : Double) -> Layout {
  let mode = if width < 820.0 {
    Compact
  } else if width < 1240.0 {
    Standard
  } else {
    Wide
  }
  let margin = if mode == Compact { 16.0 } else { 24.0 }
  let width = (width - 2.0 * margin).max(0.0).min(1280.0)
  if mode == Compact {
    { mode, width, main: width, activity: width, }
  } else {
    let columns = width - column_gap
    let activity = (columns * 0.32).max(260.0)
    { mode, width, main: columns - activity, activity, }
  }
}
