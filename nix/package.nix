{
  lib,
  stdenv,
  src,
  toolchain,
  fetchurl,
  pkg-config,
  python3,
  unzip,
  nodejs,
  makeWrapper,
  coreutils,
  bash,
  fontconfig,
  freetype,
  glib,
  harfbuzz,
  libx11,
  libxcursor,
  libxext,
  libxfixes,
  libxi,
  libxkbcommon,
  libxrandr,
  libxrender,
  vulkan-loader,
  wayland,
  wayland-protocols,
  wayland-scanner,
  avahi,
  curl,
  iproute2,
  networkmanager,
  openssl,
  systemd,
  xdg-utils,
  zenity,
}:

let
  mooncakes = lib.importJSON ./mooncakes.json;
  # Moon resolves registry versions even with --frozen. Supply a local index
  # alongside the archives so resolution can run entirely in the sandbox.
  unpackMooncakes =
    dir: dependencies:
    lib.concatMapStringsSep "\n" (
      {
        name,
        version,
        hash,
        deps ? { },
        created_at,
        olderVersions ? [ ],
      }:
      let
        checksum = builtins.convertHash {
          inherit hash;
          toHashFormat = "base16";
        };
      in
      ''
        index="$HOME/${dir}/registry/index/user/${name}.index"
        mkdir -p "$(dirname "$index")"
        cat > "$index" <<'INDEX'
        ${lib.concatMapStringsSep "\n" (
          entry:
          builtins.toJSON (
            {
              inherit name;
              deps = { };
            }
            // entry
          )
        ) olderVersions}
        ${builtins.toJSON {
          inherit
            name
            version
            deps
            created_at
            checksum
            ;
        }}
        INDEX
        source="$PWD/${dir}/.mooncakes/${name}"
        mkdir -p "$source"
        unzip -q ${
          fetchurl {
            url = "https://download.mooncakes.io/user/${name}/${version}.zip";
            inherit hash;
          }
        } -d "$source"
        printf '%s' '${checksum}' > "$source/.moon-source-archive-checksum"
        cached="$HOME/${dir}/cache/deps/v1/sources/${name}/${version}"
        mkdir -p "$(dirname "$cached")"
        cp -R "$source" "$cached"
      ''
    ) dependencies;
  skia = fetchurl {
    url = "https://github.com/wzzc-dev/skia/releases/download/dev-6d73578a36/Skia-dev-6d73578a36-linux-Release-x64.zip";
    sha256 = "79ef48c0831a5d27740e9da738236df35ac868dba95dff2ad29e91737e252a14";
  };
in
stdenv.mkDerivation {
  pname = "openquickshare";
  version = "0.1.0";
  inherit src;

  nativeBuildInputs = [
    toolchain
    pkg-config
    python3
    unzip
    nodejs
    makeWrapper
    wayland-scanner
  ];
  buildInputs = [
    fontconfig
    freetype
    glib
    harfbuzz
    libx11
    libxcursor
    libxext
    libxfixes
    libxi
    libxkbcommon
    libxrandr
    libxrender
    vulkan-loader
    wayland
    wayland-protocols
  ];

  configurePhase = ''
    runHook preConfigure
    export HOME="$TMPDIR/home"
    mkdir -p "$HOME"
    ${unpackMooncakes "." mooncakes.cli}
    ${unpackMooncakes "gui" mooncakes.gui}
    printf '%s\n' dependency-sources > "$HOME/cache/deps/.moon-cache"
    printf '%s\n' dependency-sources > "$HOME/gui/cache/deps/.moon-cache"
    # The renderer runs a nested Moon process with its own dependency cache.
    skiaModule=gui/.mooncakes/wzzc-dev/moui_skia
    mkdir -p "$skiaModule/.skia-cache"
    cp -R "$HOME/gui/cache/deps" "$skiaModule/.skia-cache/prebuild-dep-cache-renderer"
    substituteInPlace gui/.mooncakes/wzzc-dev/moui_skia_renderer/build.mbtx \
      --replace-fail '["run", "build.mbtx", "--target"' '["run", "build.mbtx", "--frozen", "--target"'
    patchShebangs --build .mooncakes gui/.mooncakes
    unzip -q ${skia} -d "$TMPDIR/skia"
    python3 gui/scripts/patch-moui.py
    runHook postConfigure
  '';

  buildPhase = ''
    runHook preBuild
    MOON_HOME="$HOME" moon build --frozen --target native
    (
      cd gui
      export MOON_HOME="$HOME/gui"
      export MOUI_SKIA_SKIA_INCLUDE="$TMPDIR/skia"
      export MOUI_SKIA_SKIA_LIB_DIR="$TMPDIR/skia/out/Release-linux-x64"
      export MOUI_SKIA_SKIA_LIB=skia
      export MOUI_SKIA_LINK_MODE=static
      export MOUI_SKIA_STUB_MODE=build
      export MOUI_SKIA_EXTRA_CC_FLAGS="-D_GLIBCXX_USE_CXX11_ABI=0 -I${toolchain}/include"
      export MOUI_SKIA_EXTRA_LINK_FLAGS="-lfontconfig -lfreetype -lharfbuzz -lpthread -ldl -lm"
      moon build --frozen --target native desktop
    )
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    app="$out/libexec/openquickshare"
    mkdir -p "$app/scripts" "$app/gui/scripts"
    for binary in _build/native/debug/build/cmd/*/*.exe; do
      install -Dm755 "$binary" "$app/$binary"
    done
    install -Dm755 gui/_build/native/debug/build/desktop/desktop.exe \
      "$app/gui/_build/native/debug/build/desktop/desktop.exe"
    install -m755 scripts/openquickshare "$app/scripts/"
    install -m755 gui/scripts/{run,pick-files} "$app/gui/scripts/"

    substituteInPlace "$app/scripts/openquickshare" \
      --replace-fail '"$root_dir/scripts/run-native"' '${coreutils}/bin/env' \
      --replace-fail 'Build first with: scripts/run-native moon build --target native' ""
    substituteInPlace "$app/gui/scripts/run" \
      --replace-fail 'if [[ ! -x "$binary" ]]; then "$here/scripts/build"; fi' "" \
      --replace-fail '$here/../scripts/openquickshare' "$out/bin/openquickshare"

    patchShebangs --host "$app"
    makeWrapper "$app/scripts/openquickshare" "$out/bin/openquickshare" \
      --prefix PATH : ${
        lib.makeBinPath [
          bash
          coreutils
          avahi
          curl
          iproute2
          networkmanager
          systemd
          xdg-utils
          zenity
        ]
      } \
      --prefix LD_LIBRARY_PATH : ${lib.makeLibraryPath [ openssl ]}
    runHook postInstall
  '';

  meta = {
    description = "Linux Quick Share client";
    homepage = "https://github.com/nakasyou/openquickshare";
    license = lib.licenses.mit;
    mainProgram = "openquickshare";
    platforms = [ "x86_64-linux" ];
  };
}
