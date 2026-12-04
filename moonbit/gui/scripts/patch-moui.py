#!/usr/bin/env python3
"""Integrate MoUI 0.7.2's GLib timers into its Linux window event loop."""
from pathlib import Path

root = Path(__file__).resolve().parent.parent / '.mooncakes/wzzc-dev/moui/backend/linux'

def replace(path, old, new):
    text = path.read_text()
    if new in text:
        return
    if old not in text:
        raise SystemExit(f'Unsupported MoUI version: expected code not found in {path}')
    path.write_text(text.replace(old, new, 1))

c = root / 'linux_timer_host.c'
replace(c, 'typedef void (*moui_linux_timer_trampoline_t)(void *closure);', 'void moui_linux_pump_glib(void) {\n  while (g_main_context_iteration(NULL, FALSE)) {}\n}\n\ntypedef void (*moui_linux_timer_trampoline_t)(void *closure);')
m = root / 'linux_app_handler.mbt'
replace(m, 'pub impl @window_linux.ApplicationHandler for LinuxNativeHostBackend with fn about_to_wait(', 'extern "C" fn oqs_pump_glib() = "moui_linux_pump_glib"\n\n///|\npub impl @window_linux.ApplicationHandler for LinuxNativeHostBackend with fn about_to_wait(')
replace(m, '  // Drain pending platform-view commands through any installed plugins.', '  oqs_pump_glib()\n  // Drain pending platform-view commands through any installed plugins.')
replace(m, '  match\n    @window_host.platform_view_plugins_next_deadline(', '  let timer_deadline = linux_monotonic_now_ms().to_int64() + 100L\n  match\n    @window_host.platform_view_plugins_next_deadline(')
replace(m, '@window_core.ControlFlow::wait_until(deadline),', '@window_core.ControlFlow::wait_until(deadline.min(timer_deadline)),')
replace(m, '    None => event_loop.set_control_flow(Wait)', '    None => event_loop.set_control_flow(@window_core.ControlFlow::wait_until(timer_deadline))')

# Keep native button interaction and accessibility while centering the icon
# and label together. Expose the existing Lucide paths to the button painter.
views = root.parent.parent / 'views'
replace(views / 'style/style_api.mbt', '  Ellipsis\n}', '  Ellipsis\n  Lucide(String)\n}')
replace(views / 'icon/icon.mbt',
        '  match name {\n',
        '''  match name {
    Lucide(name) => {
      let path = match name {
        "bluetooth" => "M7 7l10 10-5 5V2l5 5L7 17"
        "send" => "M22 2 7 17 M22 2l-7 20-4-9-9-4 20-7"
        "download" => "M12 3v12 M7 10l5 5 5-5 M3 15v4a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-4"
        "sun" => "M8 12a4 4 0 1 0 8 0a4 4 0 1 0-8 0 M12 2v2 M12 20v2 M4.93 4.93l1.41 1.41 M17.66 17.66l1.41 1.41 M2 12h2 M20 12h2 M6.34 17.66l-1.41 1.41 M19.07 4.93l-1.41 1.41"
        _ => lucide_icon_path_data(name).unwrap_or("")
      }
      svg_icon_parse("<svg viewBox=\\"0 0 24 24\\"><path d=\\"" + path + "\\"/></svg>").0
    }
''')
replace(views / 'icon/icon.mbt', '    Ellipsis => "More actions"',
        '    Ellipsis => "More actions"\n    Lucide(name) => "Lucide: " + name')

buttons = views / 'button/button.mbt'
replace(buttons, '  let icon_gap = padding_horizontal * 0.5',
        '  let icon_gap = 8.0')
source = buttons.read_text()
if '  let icon_gap = padding_horizontal * 0.5' in source:
    buttons.write_text(source.replace('  let icon_gap = padding_horizontal * 0.5', '  let icon_gap = 8.0'))
replace(buttons,
        '  let text_origin_x = ctx.frame.origin.x + padding_horizontal + icon_block_width',
        '''  let icon_origin_x = if self.leading_icon is Some(_) &&
    self.label_align == TextCenter {
    let measured = ctx.text_system.measure_text(
      @core.TextLayoutInput::new(text=self.text, font~),
    )
    let group_width = icon_block_width + measured.size.width
    ctx.frame.origin.x + padding_horizontal.max((ctx.frame.size.width - group_width) / 2.0)
  } else {
    ctx.frame.origin.x + padding_horizontal
  }
  let text_origin_x = icon_origin_x + icon_block_width''')
replace(buttons, '      icon_block_width -\n      padding_horizontal,',
        '      (text_origin_x - ctx.frame.origin.x),')
replace(buttons,
        '    Some(name) => {\n      let icon_origin_x = ctx.frame.origin.x + padding_horizontal\n      let icon_origin_y',
        '    Some(name) => {\n      let icon_origin_y')
replace(buttons, '        align=self.label_align,',
        '        align=if self.leading_icon is Some(_) && self.label_align == TextCenter { TextStart } else { self.label_align },')
