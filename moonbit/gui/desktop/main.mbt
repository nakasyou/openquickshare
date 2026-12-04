///|
fn main {
  let environment = @linux_backend.app_environment()
  let events = @apphost.HostPlatformEventSources::new()
  let resize = events
    .host_events()
    .subscription(key="viewport-resize", map=event => {
      match event {
        Resized(metrics) =>
          Some(
            @app.Msg::Resized(
              metrics.logical_size.width,
              metrics.logical_size.height,
            ),
          )
        _ => None
      }
    })
  let runtime = @runtime.new_program_with_dimensions(
    program=@app.program(environment, resize~),
    width=@app.initial_width,
    height=@app.initial_height,
  )
  @apphost.run_app("OpenQuickShare", runtime)
  .render_all(@render_skia.from_env(platform=Linux))
  .backend(
    @linux_backend.entry(
      options=@linux_backend.LinuxHostAppOptions::new(
        event_sources=Some(events),
      ),
    ),
  )
  .run()
}
