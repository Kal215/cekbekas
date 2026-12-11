//! Perekam Raw Input untuk `KEY-*` — satu-satunya bagian CLI yang menyentuh
//! keyboard secara langsung.
//!
//! # Kenapa lewat PowerShell, bukan `windows` crate
//!
//! Workspace ini `unsafe_code = "deny"`. Raw Input butuh Win32 messenger loop
//! dan struktur C — bisa ditulis aman, tapi hasilnya lapisan `unsafe` yang
//! harus diaudit sendiri. Skrip PowerShell di bawah memakai `Add-Type` (C#
//! terkelola), sehingga klaim "tool ini tidak pernah menjalankan `unsafe`
//! sebagai bagian dari dirinya sendiri" tetap benar dan bisa diperiksa di CI.
//!
//! Konsekuensinya harus diakui: rekaman bergantung pada `powershell.exe` yang
//! ada di semua Windows 11, dan startup-nya ~300 ms.
//!
//! # Kenapa `RIDEV_INPUTSINK`
//!
//! Tanpa flag itu, Raw Input hanya masuk saat window kita fokus — dan window
//! message-only memang tidak pernah fokus. Dengan `INPUTSINK`, kejadian tetap
//! diterima walau pengguna sedang mengetik di Notepad, sehingga sesi tes tidak
//! memaksa pengguna mengetik di jendela khusus yang tidak menampilkan hasil.

use cekbekas_core::rules::input::InputTrace;
use std::fmt::Write as _;
use std::process::Command;

/// Deklarasi interop Win32 + loop perekaman, dalam C# terkelola.
///
/// Dipisah dari [`record_script`] karena isinya murni deklarasi dan message
/// pump: tidak ada satu pun nilai yang bergantung pada argumen CLI. Konstanta
/// ini memakai kurung kurawal apa adanya (bukan `{{`), jadi ia disalin ke
/// skrip tanpa lewat `format!`.
const INTEROP_CS: &str = r#"Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Text;

public class CekbekasRaw {
    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTDEVICE {
        public ushort UsagePage; public ushort Usage; public uint Flags; public IntPtr Target;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUTHEADER {
        public uint Type; public uint Size; public IntPtr Device; public IntPtr WParam;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct RAWKEYBOARD {
        public ushort MakeCode; public ushort Flags; public ushort Reserved;
        public ushort VKey; public uint Message; public uint ExtraInformation;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct RAWINPUT { public RAWINPUTHEADER header; public RAWKEYBOARD keyboard; }
    [StructLayout(LayoutKind.Sequential)]
    public struct MSG {
        public IntPtr hwnd; public uint message; public IntPtr wParam; public IntPtr lParam;
        public uint time; public int ptX; public int ptY;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WNDCLASSW {
        public uint style; public IntPtr lpfnWndProc; public int cbClsExtra; public int cbWndExtra;
        public IntPtr hInstance; public IntPtr hIcon; public IntPtr hCursor;
        public IntPtr hbrBackground; public IntPtr lpszMenuName; public IntPtr lpszClassName;
    }

    public delegate IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    static WndProc _proc = DefWindowProcW;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr GetModuleHandleW(string name);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern ushort RegisterClassW(ref WNDCLASSW wc);
    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateWindowExW(uint exStyle, string cls, string name, uint style,
        int x, int y, int w, int h, IntPtr parent, IntPtr menu, IntPtr inst, IntPtr param);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] devs, uint num, uint size);
    [DllImport("user32.dll", SetLastError = true)]
    public static extern uint GetRawInputData(IntPtr hRawInput, uint cmd, byte[] data, ref uint size, uint headerSize);
    [DllImport("user32.dll")]
    public static extern bool PeekMessageW(out MSG m, IntPtr hwnd, uint min, uint max, uint remove);
    [DllImport("user32.dll")]
    public static extern bool TranslateMessage(ref MSG m);
    [DllImport("user32.dll")]
    public static extern IntPtr DispatchMessageW(ref MSG m);
    [DllImport("user32.dll")]
    public static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")]
    public static extern bool DestroyWindow(IntPtr hwnd);

    public static string Run(int seconds) {
        IntPtr inst = GetModuleHandleW(null);
        IntPtr clsName = Marshal.StringToHGlobalUni("cekbekasRawInput2");
        WNDCLASSW wc = new WNDCLASSW();
        wc.lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_proc);
        wc.hInstance = inst;
        wc.lpszClassName = clsName;
        if (RegisterClassW(ref wc) == 0) {
            int e = Marshal.GetLastWin32Error();
            if (e != 1410) return "ERR registerclass " + e;
        }

        IntPtr hwnd = CreateWindowExW(0, "cekbekasRawInput2", "", 0, 0, 0, 0, 0,
            new IntPtr(-3), IntPtr.Zero, inst, IntPtr.Zero);
        if (hwnd == IntPtr.Zero) return "ERR createwindow " + Marshal.GetLastWin32Error();

        RAWINPUTDEVICE[] rid = new RAWINPUTDEVICE[1];
        rid[0].UsagePage = 0x01;
        rid[0].Usage     = 0x06;
        rid[0].Flags     = 0x00000100;
        rid[0].Target    = hwnd;
        if (!RegisterRawInputDevices(rid, 1, (uint)Marshal.SizeOf(typeof(RAWINPUTDEVICE))))
            return "ERR registerrawinput " + Marshal.GetLastWin32Error();

        var sw = Stopwatch.StartNew();
        var sb = new StringBuilder();
        long limitMs = seconds * 1000L;
        int hdr = Marshal.SizeOf(typeof(RAWINPUTHEADER));

        while (sw.ElapsedMilliseconds < limitMs) {
            MSG m;
            if (!PeekMessageW(out m, IntPtr.Zero, 0, 0, 1)) { System.Threading.Thread.Sleep(1); continue; }
            if (m.message != 0x00FF) { TranslateMessage(ref m); DispatchMessageW(ref m); continue; }

            uint size = 0;
            GetRawInputData(m.lParam, 0x10000003, null, ref size, (uint)hdr);
            if (size == 0) continue;
            byte[] buf = new byte[size];
            if (GetRawInputData(m.lParam, 0x10000003, buf, ref size, (uint)hdr) == uint.MaxValue) continue;

            GCHandle h = GCHandle.Alloc(buf, GCHandleType.Pinned);
            RAWINPUT ri = (RAWINPUT)Marshal.PtrToStructure(h.AddrOfPinnedObject(), typeof(RAWINPUT));
            h.Free();
            if (ri.header.Type != 1) continue;

            ushort f = ri.keyboard.Flags;
            bool up  = (f & 0x01) != 0;
            bool e0  = (f & 0x02) != 0;
            long us  = sw.ElapsedTicks * 1000000L / Stopwatch.Frequency;
            sb.AppendFormat("{0}{1:X2}\t{2}\t{3}\t{4:X4}\n",
                e0 ? "E0-" : "", ri.keyboard.MakeCode, up ? "up" : "down", us, ri.keyboard.VKey);
        }
        DestroyWindow(hwnd);
        return sb.ToString();
    }
}
'@
"#;

/// Skrip PowerShell yang merekam kejadian keyboard mentah.
///
/// Mencetak satu baris per kejadian ke stdout: scancode, arah, timestamp
/// mikrodetik, dan virtual-key, dipisah TAB. Metadata ditulis sebagai baris
/// `#` di awal, sehingga rekaman bisa disimpan sebagai file teks dan dianalisis
/// ulang kapan saja tanpa alat khusus.
fn record_script(seconds: u64) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "$seconds = {seconds}");
    s.push_str(INTEROP_CS);
    // Disambung sebagai raw string terpisah, bukan lewat `format!`: blok ini
    // memuat `"#`, dan `format!` akan memaksa setiap kurung kurawal di atas
    // di-escape.
    s.push_str(
        r##"
Write-Output "# cekbekas/input-trace/v1"
Write-Output "# duration_ms=$($seconds * 1000)"
Write-Output "# guided=1"
[Console]::Out.Flush()
$raw = [CekbekasRaw]::Run($seconds)
Write-Output $raw
"##,
    );
    s
}

/// Rekam sesi input dan kembalikan hasil parse.
///
/// `guided` menentukan apakah `KEY-004` boleh menyala: hanya bila pengguna
/// memang diinstruksikan menekan semua tombol.
pub fn record(seconds: u64, guided: bool) -> Result<InputTrace, String> {
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(record_script(seconds))
        .output()
        .map_err(|e| format!("gagal menjalankan powershell: {e}"))?;

    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("ERR ") {
        let msg = text
            .lines()
            .find(|l| l.starts_with("ERR "))
            .unwrap_or("gagal merekam input")
            .to_string();
        return Err(msg);
    }
    let mut trace = cekbekas_core::sources::input_trace::parse(&text);
    // Skrip selalu mencetak `guided=1`; pemanggil yang tahu apakah instruksi
    // benar-benar diberikan. Nilai itu harus ditimpa, bukan dipercaya, karena
    // skrip tidak bisa tahu apakah pengguna dinstruksikan.
    trace.guided = guided;
    if trace.requested_ms == 0 {
        trace.requested_ms = seconds * 1000;
    }
    Ok(trace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_embeds_requested_duration() {
        let s = record_script(15);
        assert!(s.contains("$seconds = 15"));
        assert!(s.contains("duration_ms=$($seconds * 1000)"));
    }

    #[test]
    fn script_declares_trace_version_header() {
        // Header penting: rekaman disimpan sebagai file dan harus bisa
        // dikenali versinya saat dibaca ulang.
        let s = record_script(5);
        assert!(s.contains("# cekbekas/input-trace/v1"));
    }

    #[test]
    fn script_uses_input_sink_so_recording_works_without_focus() {
        let s = record_script(5);
        assert!(
            s.contains("0x00000100"),
            "RIDEV_INPUTSINK wajib: tanpa itu rekaman kosong saat Notepad fokus"
        );
    }

    #[test]
    fn interop_block_keeps_curly_braces_literal() {
        // Regresi: blok ini dulu satu `format!` raksasa, jadi setiap `{`
        // harus di-escape jadi `{{`. Kalau ada yang menambahkan escape lagi,
        // `cargo build` tetap lolos tetapi C# gagal compile saat runtime —
        // rekaman langsung mati tanpa satu pun error Rust.
        assert!(
            !INTEROP_CS.contains("{{"),
            "kurung kurawal di konstanta interop tidak boleh di-escape"
        );
        assert!(INTEROP_CS.contains("public class CekbekasRaw {"));
    }

    #[test]
    fn generated_script_is_valid_cs_with_balanced_braces() {
        let s = record_script(5);
        let cs = &s[s.find("Add-Type").expect("blok interop")..];
        let open = cs.matches('{').count();
        let close = cs.matches('}').count();
        assert_eq!(open, close, "kurung kurawal C# harus seimbang: {cs}");
    }
}
