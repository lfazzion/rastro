#[path = "src/logo.rs"]
mod logo;

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/logo.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_resources();
    }
}

/// Icon, manifest and version of the executable. Without the Windows SDK the app still builds,
/// but without them, so the build says so.
fn embed_windows_resources() {
    if let Err(error) = try_embed_windows_resources() {
        println!("cargo:warning=executável sem ícone, manifesto e versão: {error}");
    }
}

fn try_embed_windows_resources() -> Result<(), String> {
    let out = PathBuf::from(env::var("OUT_DIR").map_err(|e| e.to_string())?);
    let write = |name: &str, content: &[u8]| {
        fs::write(out.join(name), content).map_err(|e| format!("{name}: {e}"))
    };
    let version = env::var("CARGO_PKG_VERSION").map_err(|e| e.to_string())?;
    let number = |name: &str| env::var(name).unwrap_or_else(|_| "0".into());
    let (major, minor, patch) = (
        number("CARGO_PKG_VERSION_MAJOR"),
        number("CARGO_PKG_VERSION_MINOR"),
        number("CARGO_PKG_VERSION_PATCH"),
    );

    write("rastro.ico", &generate_ico(&[16, 20, 24, 32, 48, 64, 128, 256]))?;
    write(
        "rastro.manifest",
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{major}.{minor}.{patch}.0" processorArchitecture="*" name="Rastro.Desktop" type="win32"/>
  <description>Rastro</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#
        )
        .as_bytes(),
    )?;
    write(
        "rastro.rc",
        format!(
            r#"1 ICON "rastro.ico"
1 24 "rastro.manifest"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEOS 0x40004
FILETYPE 0x1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "041604B0"
    BEGIN
      VALUE "FileDescription", "Rastro"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "Rastro"
      VALUE "OriginalFilename", "Rastro.exe"
      VALUE "ProductName", "Rastro"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0416, 1200
  END
END
"#
        )
        .as_bytes(),
    )?;

    let rc_exe = find_rc_exe().ok_or("rc.exe do Windows SDK não foi encontrado")?;
    let status = Command::new(rc_exe)
        .current_dir(&out)
        .args(["/nologo", "/c", "65001", "/fo", "rastro.res", "rastro.rc"])
        .status()
        .map_err(|e| format!("rc.exe: {e}"))?;
    if !status.success() {
        return Err(format!("rc.exe terminou com {status}"));
    }
    println!(
        "cargo:rustc-link-arg-bin=rastro={}",
        out.join("rastro.res").display()
    );
    Ok(())
}

fn find_rc_exe() -> Option<PathBuf> {
    if Command::new("rc.exe")
        .arg("/?")
        .output()
        .is_ok()
    {
        return Some(PathBuf::from("rc.exe"));
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "x86",
        Ok("aarch64") => "arm64",
        _ => "x64",
    };

    let kits_root = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let entries = fs::read_dir(kits_root).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    versions.reverse();

    for ver in versions {
        let candidate = ver.join(arch).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Windows `.ico` with one 32-bit BGRA bitmap per size.
fn generate_ico(sizes: &[u32]) -> Vec<u8> {
    let mut frames: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        frames.push((sz, build_bmp_icon_frame(sz)));
    }

    let count = frames.len() as u16;
    let mut out = Vec::new();
    // ICONDIR header (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (frames.len() as u32) * 16;
    for (sz, data) in &frames {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // width
        out.push(dim); // height
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }

    for (_, data) in frames {
        out.extend_from_slice(&data);
    }
    out
}

fn build_bmp_icon_frame(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let and_row_bytes = (w.div_ceil(32)) * 4;
    let pixel_bytes = w * h * 4;
    let mask_bytes = and_row_bytes * h;

    let mut buf = Vec::with_capacity(40 + pixel_bytes + mask_bytes);
    // BITMAPINFOHEADER (40 bytes), height = 2 * h for XOR + AND masks
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(size as i32).to_le_bytes());
    buf.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&32u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    buf.extend_from_slice(&((pixel_bytes + mask_bytes) as u32).to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    // Bitmaps store the bottom row first, in BGRA order.
    for row in logo::rgba(w).chunks_exact(w * 4).rev() {
        for &[r, g, b, a] in row.as_chunks::<4>().0 {
            buf.extend_from_slice(&[b, g, r, a]);
        }
    }

    // AND mask (all zeros since 32-bit alpha channel defines transparency)
    buf.resize(buf.len() + mask_bytes, 0);
    buf
}
