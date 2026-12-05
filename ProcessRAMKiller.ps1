<#
    Process RAM Killer - GUI (v6)
    Tab 1 "Browser Process Killer": scan proses Tab & Ekstensi dari Chrome, Edge, dan
           Firefox berdasar rentang RAM, kill via PID (WMI).
    Tab 2 "Top Proses (Semua)": scan Top-N proses APAPUN (bukan cuma browser) yang paling
           banyak makan RAM, termasuk deteksi status "Tidak Merespons" (Not Responding).
    Tab 3 "Monitor Sistem": deteksi otomatis saat PC terasa berat (CPU/RAM/lag UI) dan
           menunjuk proses tersangka, dengan alert banner + notifikasi tray.

    Fitur lain: kunci nama file exe + wajib Administrator, single-instance (Mutex),
    minimize/close ke system tray (aplikasi tetap jalan di background), menu "Readme"
    yang menarik konten dari telegra.ph.
#>

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

# ------ P/Invoke user32.dll: dipakai untuk membawa window browser (yang
# ------ menaungi proses tersangka) ke depan layar. TIDAK ADA API resmi untuk
# ------ langsung fokus ke TAB spesifik dari luar browser -- ini cuma bisa
# ------ membuka WINDOW-nya, tab aktif di window itu tergantung state browser.
Add-Type @'
using System;
using System.Runtime.InteropServices;

public class Win32Api {
    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")]
    public static extern bool ShowWindowAsync(IntPtr hWnd, int nCmdShow);

    // ------ Dipakai untuk "membangunkan" layar saat ada notifikasi penting:
    [DllImport("user32.dll")]
    public static extern IntPtr PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, UIntPtr dwExtraInfo);
    [DllImport("kernel32.dll")]
    public static extern uint SetThreadExecutionState(uint esFlags);

    // ------ Dipakai untuk mencari window SUNGGUHAN milik suatu PID lewat
    // ------ Z-order asli dari Windows -- jauh lebih akurat daripada
    // ------ System.Diagnostics.Process.MainWindowHandle bawaan .NET, yang
    // ------ cuma menebak SATU window secara sembarangan (sering salah kalau
    // ------ satu proses browser punya beberapa window terbuka sekaligus).
    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")]
    private static extern int GetWindowTextLength(IntPtr hWnd);

    // ------ Enumerasi SEMUA window top-level yang kelihatan & punya judul
    // ------ milik PID tertentu -- bukan cuma satu window "tebakan" seperti
    // ------ MainWindowHandle. Dikerjakan sepenuhnya di C# supaya delegate
    // ------ EnumWindows tetap hidup selama callback berjalan (delegate dari
    // ------ PowerShell scriptblock gampang di-garbage-collect prematur).
    public static System.Collections.Generic.List<IntPtr> GetTopLevelWindowsForProcess(int targetPid) {
        var result = new System.Collections.Generic.List<IntPtr>();
        EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            if (pid == (uint)targetPid && IsWindowVisible(hWnd) && GetWindowTextLength(hWnd) > 0) {
                result.Add(hWnd);
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    // ------ Info memori fisik lewat GlobalMemoryStatusEx -- panggilan native
    // ------ yang sangat murah (mikrodetik), JAUH lebih ringan daripada WMI/CIM,
    // ------ jadi aman dipanggil tiap 1 detik dari UI thread untuk grafik memory
    // ------ tanpa bikin aplikasi lag. Return: [persen terpakai, total byte, terpakai byte].
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private class MEMORYSTATUSEX {
        public uint dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

    public static double[] GetMemoryInfo() {
        MEMORYSTATUSEX m = new MEMORYSTATUSEX();
        if (!GlobalMemoryStatusEx(m)) { return new double[] { 0, 0, 0 }; }
        double total = (double)m.ullTotalPhys;
        double used = total - (double)m.ullAvailPhys;
        double pct = total > 0 ? (used / total * 100.0) : 0;
        return new double[] { pct, total, used };
    }

    // ------ CPU % TOTAL lewat GetSystemTimes -- native, mikrodetik, BUKAN WMI/CIM.
    // ------ Dipakai khusus untuk Grafik CPU supaya aman di-polling sampai tiap
    // ------ 0,5 detik tanpa mengulang masalah lag yang pernah terjadi waktu
    // ------ fitur Bandwidth masih pakai Get-CimInstance di UI thread.
    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME_CPU { public uint dwLowDateTime; public uint dwHighDateTime; }

    [DllImport("kernel32.dll")]
    private static extern bool GetSystemTimes(out FILETIME_CPU idle, out FILETIME_CPU kernel, out FILETIME_CPU user);

    private static ulong _prevIdle, _prevKernel, _prevUser;
    private static bool _hasPrevCpu = false;

    private static ulong ToULong(FILETIME_CPU ft) {
        return ((ulong)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    }

    // ------ Versi "mentah": kembalikan idle/kernel/user time apa adanya,
    // ------ TANPA state statis internal. Perhitungan delta (sebelum vs
    // ------ sekarang) dipindah ke PowerShell ($script:...) supaya gampang
    // ------ diperiksa/di-debug, konsisten dengan pola state di seluruh
    // ------ bagian lain aplikasi ini (bukan disembunyikan di static field C#).
    public static ulong[] GetRawCpuTimes() {
        FILETIME_CPU idle, kernel, user;
        if (!GetSystemTimes(out idle, out kernel, out user)) { return new ulong[] { 0, 0, 0 }; }
        return new ulong[] { ToULong(idle), ToULong(kernel), ToULong(user) };
    }

    public static double GetCpuUsagePercent() {
        FILETIME_CPU idle, kernel, user;
        if (!GetSystemTimes(out idle, out kernel, out user)) { return 0; }

        ulong idleVal = ToULong(idle);
        ulong kernelVal = ToULong(kernel);  // ------ kernel time SUDAH termasuk idle time di Windows
        ulong userVal = ToULong(user);

        if (!_hasPrevCpu) {
            _prevIdle = idleVal; _prevKernel = kernelVal; _prevUser = userVal;
            _hasPrevCpu = true;
            return 0;   // ------ panggilan pertama belum ada baseline buat hitung delta
        }

        ulong idleDiff = idleVal - _prevIdle;
        ulong kernelDiff = kernelVal - _prevKernel;
        ulong userDiff = userVal - _prevUser;
        _prevIdle = idleVal; _prevKernel = kernelVal; _prevUser = userVal;

        ulong totalDiff = kernelDiff + userDiff;
        if (totalDiff == 0) { return 0; }

        double busy = (double)(totalDiff - idleDiff) / (double)totalDiff * 100.0;
        if (busy < 0) { busy = 0; }
        if (busy > 100) { busy = 100; }
        return busy;
    }

    // ------ Dipakai untuk bersihkan HANDLE ikon dinamis (Grafik Memory di Tray)
    // ------ setiap kali diganti -- tanpa ini, handle GDI bisa menumpuk/bocor
    // ------ kalau ikon di-update terus-menerus dalam waktu lama.
    [DllImport("user32.dll")]
    public static extern bool DestroyIcon(IntPtr hIcon);
}
'@





# ------ PASTIKAN HANYA SATU INSTANCE: pakai named Mutex sistem operasi.
# ------ "Global\" supaya berlaku lintas session Windows (bukan cuma per-user),
# ------ jadi kalau user menjalankan script ini dua kali (atau dua user beda
# ------ menjalankannya bersamaan di mesin yang sama), instance kedua akan
# ------ terdeteksi dan langsung keluar tanpa membuka window/timer/tray icon baru.
# ------ PID proses aplikasi ini sendiri. Dipakai di SEMUA fungsi scan/kill
# ------ (Tab1 Browser Killer, Tab2 Top Proses, Tab3 Monitor Sistem) supaya
# ------ ProcessRAMKiller TIDAK PERNAH muncul di daftar yang bisa di-kill,
# ------ dan TIDAK PERNAH ditandai sebagai "tersangka" -- mencegah aplikasi
# ------ "bunuh diri" sendiri baik lewat kill manual maupun autokill.
$script:MyPid = [System.Diagnostics.Process]::GetCurrentProcess().Id

# ------ Waktu aplikasi mulai dijalankan -- dipakai untuk hitung "lama berjalan"
# ------ di menu klik-kanan tray.
$script:AppStartTime = Get-Date

# ------ Ikon aplikasi: digambar terprogram (bukan file .ico eksternal, supaya
# ------ script ini tetap satu file / gampang di-compile ke exe). Dipakai untuk
# ------ ikon window utama (taskbar/Alt+Tab) DAN ikon system tray -- SAMA PERSIS,
# ------ sesuai permintaan.
# ------ Gambar tampilan ikon (lingkaran gradasi ungu + simbol pulsa) di atas
# ------ satu Bitmap ukuran $size x $size.
function New-AppIconBitmap {
    param([int]$size)

    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([System.Drawing.Color]::Transparent)

        $purpleDark  = [System.Drawing.Color]::FromArgb(255, 90, 10, 120)
        $purpleLight = [System.Drawing.Color]::FromArgb(255, 168, 60, 202)
        $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            (New-Object System.Drawing.Point(0, 0)), (New-Object System.Drawing.Point($size, $size)),
            $purpleLight, $purpleDark)
        $margin = [Math]::Max(1, [int]($size * 0.03))
        $g.FillEllipse($brush, $margin, $margin, ($size - 2 * $margin), ($size - 2 * $margin))

        $penWidth = [Math]::Max(1.4, $size * 0.07)
        $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, $penWidth)
        $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
        $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round

        # ------ Simbol pulsa/aktivitas (mengingatkan grafik monitor), diskalakan
        # ------ proporsional ke ukuran ikon ($size), bukan koordinat mati 32px.
        function P([double]$fx, [double]$fy) { New-Object System.Drawing.PointF([single]($fx * $size), [single]($fy * $size)) }
        $pts = @(
            (P 0.19 0.63), (P 0.38 0.63), (P 0.47 0.31), (P 0.56 0.75), (P 0.66 0.50), (P 0.81 0.50)
        )
        $g.DrawLines($pen, $pts)
        $pen.Dispose(); $brush.Dispose()

        return $bmp
    } finally {
        $g.Dispose()
    }
}

# ------ Susun file .ICO SUNGGUHAN (multi-resolusi: 16/24/32/48 px) di memori,
# ------ lalu muat sebagai System.Drawing.Icon. Ini penting supaya taskbar
# ------ (biasanya minta 16-24px), title bar, dan Alt+Tab (32-48px) semuanya
# ------ dapat gambar yang tajam -- bukan satu ukuran tunggal yang di-stretch
# ------ paksa oleh Windows (bisa jadi buram/terlihat "beda" dari ikon aslinya).
function New-AppIcon {
    # ------ SELURUH pembuatan ikon custom (multi-resolusi, format PNG-in-ICO)
    # ------ dibungkus try/catch. Format ini historisnya TIDAK selalu didukung
    # ------ System.Drawing.Icon di semua versi .NET Framework -- tergantung
    # ------ versi .NET yang dipakai ps2exe saat compile. Kalau gagal karena
    # ------ alasan apapun, jatuh ke ikon bawaan Windows (SystemIcons::Application)
    # ------ supaya ikon custom yang cuma kosmetik TIDAK PERNAH bikin seluruh
    # ------ aplikasi gagal start.
    try {
        $sizes = @(16, 24, 32, 48)
        $pngBytesList = @()
        foreach ($sz in $sizes) {
            $bmp = New-AppIconBitmap -size $sz
            $ms = New-Object System.IO.MemoryStream
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
            $pngBytesList += ,($ms.ToArray())
            $ms.Dispose()
            $bmp.Dispose()
        }

        $out = New-Object System.IO.MemoryStream
        $bw = New-Object System.IO.BinaryWriter($out)

        # ------ ICONDIR header
        $bw.Write([UInt16]0)          # reserved
        $bw.Write([UInt16]1)          # type = icon
        $bw.Write([UInt16]$sizes.Count)

        $headerSize = 6 + (16 * $sizes.Count)
        $offset = $headerSize

        for ($i = 0; $i -lt $sizes.Count; $i++) {
            $sz = $sizes[$i]
            $dataLen = $pngBytesList[$i].Length
            $dim = if ($sz -ge 256) { 0 } else { $sz }
            $bw.Write([byte]$dim)     # width (0 = 256)
            $bw.Write([byte]$dim)     # height
            $bw.Write([byte]0)        # color palette
            $bw.Write([byte]0)        # reserved
            $bw.Write([UInt16]1)      # color planes
            $bw.Write([UInt16]32)     # bits per pixel
            $bw.Write([UInt32]$dataLen)
            $bw.Write([UInt32]$offset)
            $offset += $dataLen
        }

        foreach ($pngBytes in $pngBytesList) {
            $bw.Write($pngBytes)
        }

        $bw.Flush()
        $out.Position = 0
        $icon = New-Object System.Drawing.Icon($out)
        $bw.Close()

        # ------ Verifikasi eksplisit: pastikan hasilnya BENAR objek Icon,
        # ------ bukan $null atau tipe lain yang lolos tanpa exception.
        if ($icon -isnot [System.Drawing.Icon]) {
            throw "Hasil pembuatan ikon bukan objek System.Drawing.Icon yang valid."
        }
        return $icon
    } catch {
        return [System.Drawing.SystemIcons]::Application
    }
}
$script:AppIcon = $null
try {
    $script:AppIcon = New-AppIcon
} catch {
    $script:AppIcon = [System.Drawing.SystemIcons]::Application
}
if ($null -eq $script:AppIcon) {
    $script:AppIcon = [System.Drawing.SystemIcons]::Application
}

# ------ Beri identitas Application User Model ID yang KHUSUS untuk aplikasi
# ------ ini (bukan powershell.exe/pwsh.exe). Tanpa ini, kalau dijalankan
# ------ sebagai .ps1 langsung (belum di-compile ke .exe), Windows kadang
# ------ tetap menampilkan ikon HOST PROCESS (PowerShell) di taskbar untuk
# ------ window GUI ini, walau Form.Icon sudah di-set custom -- soal identitas
# ------ taskbar, bukan soal ikonnya salah gambar.
try {
    Add-Type @'
using System.Runtime.InteropServices;
public class AppIdHelper {
    [DllImport("shell32.dll", SetLastError = true)]
    public static extern int SetCurrentProcessExplicitAppUserModelID([MarshalAs(UnmanagedType.LPWStr)] string AppID);
}
'@
    [AppIdHelper]::SetCurrentProcessExplicitAppUserModelID("ProcessRAMKiller.App") | Out-Null
} catch {}



# =========================================================================
# === PENGAMANAN AWAL (TIDAK BISA DILEWATI) ===
# =========================================================================
$script:RequiredExeName = "ProcessRAMKiller.exe"

# 1. Cek Nama File
# Jika dijalankan sebagai .ps1, kita anggap ini tahap development (boleh).
# Jika dijalankan sebagai .exe, nama file HARUS persis ProcessRAMKiller.exe.
$script:CurrentProcess = [System.Diagnostics.Process]::GetCurrentProcess()
$script:CurrentExeName = $script:CurrentProcess.MainModule.FileName

# Deteksi apakah sedang berjalan sebagai script .ps1 atau .exe
$isScript = $script:CurrentExeName -match 'powershell|pwsh'
$actualFileName = [System.IO.Path]::GetFileName($script:CurrentExeName)

if (-not $isScript -and $actualFileName -ne $script:RequiredExeName) {
    [System.Windows.Forms.MessageBox]::Show(
        "Aplikasi ini hanya boleh dijalankan lewat file bernama '$script:RequiredExeName'.`n`nNama file saat ini: $actualFileName`n`nJangan rename file exe-nya.",
        "Nama File Tidak Sesuai",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
    exit
}

# 2. Cek Hak Administrator
$script:CurrentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$script:CurrentPrincipal = New-Object Security.Principal.WindowsPrincipal($script:CurrentIdentity)
$script:IsAdmin = $script:CurrentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $script:IsAdmin) {
    [System.Windows.Forms.MessageBox]::Show(
        "Aplikasi ini harus dijalankan sebagai Administrator.`n`nKlik kanan '$script:RequiredExeName' lalu pilih 'Run as administrator'.",
        "Perlu Hak Administrator",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
    exit
}
# =========================================================================

$script:SingleInstanceMutexName = "Global\ProcessRAMKiller_SingleInstance_Mutex"
$script:createdNewInstance = $false
try {
    $script:appMutex = New-Object System.Threading.Mutex($true, $script:SingleInstanceMutexName, [ref]$script:createdNewInstance)
} catch {
    # Kalau mutex gagal dibuat/diakses, tidak ada jaminan single-instance --
    # amannya keluar daripada jalan dobel (mis. nama dipakai objek lain).
    [System.Windows.Forms.MessageBox]::Show(
        "Tidak bisa memverifikasi single-instance (mutex sistem gagal dibuat). Agar aman tidak jalan dobel, aplikasi keluar. Kalau kamu yakin Process RAM Killer tidak sedang berjalan, tunggu beberapa detik lalu coba lagi.",
        "Gagal Verifikasi Instance",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    ) | Out-Null
    [System.Environment]::Exit(1)
}

if (-not $script:createdNewInstance) {
    [System.Windows.Forms.MessageBox]::Show(
        "Process RAM Killer sudah berjalan. Cek ikon di system tray (biasanya di dekat jam, mungkin tersembunyi di panah 'show hidden icons').",
        "Aplikasi Sudah Berjalan",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Information
    ) | Out-Null
    [System.Environment]::Exit(0)
}

# ------ Simpan mapping displayText -> PID untuk masing-masing tab
$script:ProcessMap = @{}
$script:TopProcessMap = @{}

# ------ Mapping displayText -> nama browser, dipakai untuk mewarnai baris di
# ------ Tab 1 (owner-draw) supaya tandanya kelihatan bukan cuma dari teks.
$script:ProcessBrowserMap = @{}

# ------ Warna latar baris per browser (dipakai di owner-draw CheckedListBox)
# ------ dan warna teks lebih gelap untuk label checkbox filter -- biar dua
# ------ penanda ini (baris & checkbox) konsisten satu sama lain.
$script:BrowserColors = @{
    "Chrome"  = [System.Drawing.Color]::FromArgb(214, 231, 255)  # biru muda
    "Edge"    = [System.Drawing.Color]::FromArgb(207, 244, 234)  # hijau toska muda
    "Firefox" = [System.Drawing.Color]::FromArgb(255, 226, 196)  # oranye muda
}
$script:BrowserTextColors = @{
    "Chrome"  = [System.Drawing.Color]::FromArgb(20, 80, 190)
    "Edge"    = [System.Drawing.Color]::FromArgb(0, 120, 95)
    "Firefox" = [System.Drawing.Color]::FromArgb(195, 95, 0)
}

# ------ Buat Form utama
# ------ Faktor skala UNTUK BLOK GRAFIK SAJA (bar Rentang/Kecepatan + Memory +
# ------ CPU + Disk Read/Write di sidebar kanan) -- dihitung PAS SESUAI
# ------ GEOMETRI SEBENARNYA dari susunan panel itu, bukan perkiraan kasar.
# ------ Window ini FixedDialog (tidak bisa di-resize tangan user), jadi
# ------ "responsif" di sini artinya: dihitung ulang dari tinggi layar yang
# ------ sebenarnya tersedia saat aplikasi start.
#
# ------ FixedTotal (462) & PerScaleUnit (348) di bawah adalah jumlah dari
# ------ SEMUA elemen tetap vs yang ikut skala di susunan sidebar:
#   38 (margin atas) + 68 (bar kontrol, tetap) + 8 (gap)
#   + [60 (header Memory, tetap) + 140*S (chart Memory)] + 10 (gap)
#   + [54 (header CPU, tetap)    + 104*S (chart CPU)]    + 10 (gap)
#   + [54 (header Disk, tetap)   + 104*S (chart Disk)]   + 20 (margin bawah)
#   = 462 + 348*S
# ------ PENTING: kalau ukuran panel/header/gap di bagian pembuatan sidebar
# ------ (jauh di bawah) diubah, DUA ANGKA INI (462 & 348) harus dihitung
# ------ ulang & disesuaikan juga -- supaya rumus skala tetap akurat.
$script:GraphFixedTotal    = 462.0
$script:GraphPerScaleUnit  = 348.0
$script:GraphChromeReserve = 70.0   # ------ cadangan title bar jendela + margin aman

$availableHeight = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea.Height - $script:GraphChromeReserve
$idealScale = ($availableHeight - $script:GraphFixedTotal) / $script:GraphPerScaleUnit

# ------ Default 1.0 kalau layar cukup lega (tidak perlu "memaksa" memperbesar
# ------ chart sekadar mengisi semua ruang kosong di layar besar) -- skala
# ------ cuma MENGECIL kalau layar memang tidak cukup muat ukuran standar,
# ------ dan dibatasi 0.5x-1.3x supaya chart tidak pernah hilang total atau
# ------ jadi raksasa tak proporsional.
if ($idealScale -ge 1.0) {
    $script:GraphScale = 1.0
} else {
    $script:GraphScale = [Math]::Max(0.5, [Math]::Min(1.3, $idealScale))
}

function Get-ScaledGraphSize {
    param([double]$Px)
    return [int]([Math]::Round($Px * $script:GraphScale))
}

$form = New-Object System.Windows.Forms.Form
$form.Text = "Process RAM Killer"
$form.Size = New-Object System.Drawing.Size(600, 690)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.MinimizeBox = $true
try { $form.Icon = $script:AppIcon } catch {}

# ------ Tangkap ClientSize ASLI (area DALAM window, tidak termasuk title bar)
# ------ persis setelah FormBorderStyle & Size awal diset -- dipakai sebagai
# ------ acuan pasti nanti di Update-GraphSidebarSize, supaya tidak perlu
# ------ MENEBAK tinggi title bar sama sekali (sumber bug Disk Read/Write
# ------ kepotong sebelumnya: $form.Height yang diset manual TERMASUK title
# ------ bar, padahal semua koordinat panel dihitung relatif ke client area).
$script:BaseClientWidthNoGraph  = $form.ClientSize.Width
$script:BaseClientHeightNoGraph = $form.ClientSize.Height

# =========================================================================
# ================================ SPLASH SCREEN ==========================
# =========================================================================
# Ditampilkan SEDINI MUNGKIN (sebelum menu/tab/kontrol lain dibuat, dan
# sebelum scan proses awal di Add_Shown yang butuh waktu) supaya user langsung
# dapat feedback visual begitu aplikasi dijalankan, bukan layar kosong.
# TopMost supaya tetap di depan walau window utama ikut muncul belakangan;
# ditutup sendiri di akhir Add_Shown, setelah scan awal & timer semuanya jalan.
$splashForm = New-Object System.Windows.Forms.Form
$splashForm.FormBorderStyle = "None"
$splashForm.StartPosition = "CenterScreen"
$splashForm.Size = New-Object System.Drawing.Size(380, 220)
$splashForm.BackColor = [System.Drawing.Color]::FromArgb(250, 243, 252)
$splashForm.ShowInTaskbar = $false
$splashForm.TopMost = $true
try { $splashForm.Icon = $script:AppIcon } catch {}

$splashBorderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(139, 18, 174), 2)
$splashForm.Add_Paint({
    param($eventSender, $e)
    $e.Graphics.DrawRectangle($splashBorderPen, 1, 1, ($splashForm.Width - 3), ($splashForm.Height - 3))
})

$picSplashIcon = New-Object System.Windows.Forms.PictureBox
$picSplashIcon.Size = New-Object System.Drawing.Size(64, 64)
$picSplashIcon.Location = New-Object System.Drawing.Point(158, 24)
$picSplashIcon.SizeMode = "CenterImage"
try { $picSplashIcon.Image = $script:AppIcon.ToBitmap() } catch {}
$splashForm.Controls.Add($picSplashIcon)

$lblSplashTitle = New-Object System.Windows.Forms.Label
$lblSplashTitle.Text = "Process RAM Killer"
$lblSplashTitle.Font = New-Object System.Drawing.Font("Segoe UI", 14, [System.Drawing.FontStyle]::Bold)
$lblSplashTitle.ForeColor = [System.Drawing.Color]::FromArgb(90, 10, 120)
$lblSplashTitle.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$lblSplashTitle.Location = New-Object System.Drawing.Point(0, 96)
$lblSplashTitle.Size = New-Object System.Drawing.Size(380, 32)
$splashForm.Controls.Add($lblSplashTitle)

$lblSplashStatus = New-Object System.Windows.Forms.Label
$lblSplashStatus.Text = "Memuat aplikasi..."
$lblSplashStatus.Font = New-Object System.Drawing.Font("Segoe UI", 9)
$lblSplashStatus.ForeColor = [System.Drawing.Color]::DimGray
$lblSplashStatus.TextAlign = [System.Drawing.ContentAlignment]::MiddleCenter
$lblSplashStatus.Location = New-Object System.Drawing.Point(0, 130)
$lblSplashStatus.Size = New-Object System.Drawing.Size(380, 20)
$splashForm.Controls.Add($lblSplashStatus)

$progSplash = New-Object System.Windows.Forms.ProgressBar
$progSplash.Style = "Marquee"
$progSplash.MarqueeAnimationSpeed = 30
$progSplash.Location = New-Object System.Drawing.Point(40, 165)
$progSplash.Size = New-Object System.Drawing.Size(300, 14)
$splashForm.Controls.Add($progSplash)

$splashForm.Show()
$splashForm.Refresh()
[System.Windows.Forms.Application]::DoEvents()

# ------ Fungsi kecil: perbarui teks status di splash, dipanggil dari
# ------ beberapa titik lambat (scan awal, dsb) supaya user tahu progresnya,
# ------ bukan cuma teks "Memuat aplikasi..." statis yang tidak berubah.
function Set-SplashStatus {
    param([string]$Text)
    try {
        $lblSplashStatus.Text = $Text
        $splashForm.Refresh()
        [System.Windows.Forms.Application]::DoEvents()
    } catch {}
}

function Close-SplashScreen {
    try {
        $splashForm.Close()
        $splashForm.Dispose()
    } catch {}
}

# ------ Menu bar di paling atas: Readme, Kelola Pengecualian, Statistik Warning
$menuStrip = New-Object System.Windows.Forms.MenuStrip
$menuStrip.Dock = "Top"
$menuItemReadme = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemReadme.Text = "Readme"
$menuStrip.Items.Add($menuItemReadme) | Out-Null
$menuItemExclusions = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemExclusions.Text = "Kelola Pengecualian"
$menuStrip.Items.Add($menuItemExclusions) | Out-Null
$menuItemStats = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemStats.Text = "Statistik Warning"
$menuStrip.Items.Add($menuItemStats) | Out-Null

# Pasang Event Handler (Hanya Sekali)
$menuItemReadme.Add_Click({ Show-ReadmeForm })
$menuItemExclusions.Add_Click({ Show-ExceptionsForm })
$menuItemStats.Add_Click({ Show-StatsForm })

# =========================================================================
# === PATCH MENU ATAS START ===
# =========================================================================
function Show-ReadmeForm {
    $readmeForm = New-Object System.Windows.Forms.Form
    $readmeForm.Text = "Readme - Process RAM Killer"
    $readmeForm.Size = New-Object System.Drawing.Size(700, 600)
    $readmeForm.StartPosition = "CenterParent"
    try { $readmeForm.Icon = $script:AppIcon } catch {}

    $webBrowser = New-Object System.Windows.Forms.WebBrowser
    $webBrowser.Dock = "Fill"
    $webBrowser.IsWebBrowserContextMenuEnabled = $false
    $webBrowser.ScriptErrorsSuppressed = $true

    $pnlBottom = New-Object System.Windows.Forms.Panel
    $pnlBottom.Dock = "Bottom"
    $pnlBottom.Height = 45
    $readmeForm.Controls.Add($pnlBottom)

    $btnUpdate = New-Object System.Windows.Forms.Button
    $btnUpdate.Text = "Perbarui dari Internet"
    $btnUpdate.Location = New-Object System.Drawing.Point(10, 10)
    $btnUpdate.Size = New-Object System.Drawing.Size(180, 28)
    $btnUpdate.Enabled = $false
    $pnlBottom.Controls.Add($btnUpdate)

    $lblStatus = New-Object System.Windows.Forms.Label
    $lblStatus.Text = "Memuat..."
    $lblStatus.Location = New-Object System.Drawing.Point(200, 15)
    $lblStatus.AutoSize = $true
    $pnlBottom.Controls.Add($lblStatus)

    $readmeForm.Controls.Add($webBrowser)
    $webBrowser.BringToFront()

    $cacheDir = Join-Path $env:LOCALAPPDATA "ProcessRAMKiller"
    if (-not (Test-Path $cacheDir)) { New-Item -Path $cacheDir -ItemType Directory -Force | Out-Null }
    $cacheFile = Join-Path $cacheDir "readme_cache.html"
    $readmeUrl = "https://telegra.ph/Readme-ProcessRAMKiller-09-24"

    $loadContent = {
        param($fromInternet)
        try {
            # Fungsi internal: Ekstrak isi dari tag <article> atau <div class="tgme_page_content">
            # lalu masukkan ke dalam template HTML bersih milik kita sendiri.
            $extractHtml = {
                param($html)
                if ([string]::IsNullOrWhiteSpace($html)) { return $html }

                # 1. Coba ekstrak dari tag <article>
                if ($html -match '(?s)<article[^>]*>(.*?)</article>') {
                    $innerContent = $Matches[1]
                } 
                # 2. Jika tidak ada <article>, coba ekstrak dari div content Telegra.ph
                elseif ($html -match '(?s)<div class="tgme_page_content"[^>]*>(.*?)</div>') {
                    $innerContent = $Matches[1]
                }
                # 3. Jika masih tidak ada, ambil dari setelah tag <body> sampai sebelum "Report content"
                elseif ($html -match '(?s)<body[^>]*>(.*)') {
                    $innerContent = $Matches[1]
                    $reportIdx = $innerContent.IndexOf("Report content on this page")
                    if ($reportIdx -gt 0) {
                        $innerContent = $innerContent.Substring(0, $reportIdx)
                    }
                }
                else {
                    $innerContent = $html
                }

                # 4. Bungkus kembali dengan HTML bersih dan CSS elegan
                $cleanTemplate = @"
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
    body {
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        background-color: #f8f9fa;
        color: #333;
        margin: 0;
        padding: 20px;
        line-height: 1.6;
    }
    h1, h2, h3 { color: #5a0a78; }
    a { color: #8b12ae; text-decoration: none; }
    a:hover { text-decoration: underline; }
    img { max-width: 100%; height: auto; border-radius: 8px; }
    blockquote {
        border-left: 4px solid #8b12ae;
        margin: 0;
        padding-left: 15px;
        color: #555;
        background: #f0f0f0;
        padding: 10px;
        border-radius: 4px;
    }
    figure { margin: 0; padding: 0; }
    figcaption { font-size: 0.9em; color: #777; text-align: center; margin-top: 5px; }
</style>
</head>
<body>
$innerContent
</body>
</html>
"@
                return $cleanTemplate
            }

            if (-not $fromInternet -and (Test-Path $cacheFile)) {
                $html = Get-Content -Path $cacheFile -Raw -Encoding UTF8
                $html = & $extractHtml $html
                $webBrowser.DocumentText = $html
                $lblStatus.Text = "Dimuat dari Cache."
                $btnUpdate.Enabled = $true
                return
            }

            $lblStatus.Text = "Mengunduh dari internet..."
            $webBrowser.DocumentText = "<html><body style='font-family:sans-serif;text-align:center;padding:50px;'><h2>Sedang mengunduh Readme...</h2><p>Harap tunggu.</p></body></html>"
            [System.Windows.Forms.Application]::DoEvents()

            $btnUpdate.Enabled = $false
            $sync = [hashtable]::Synchronized(@{ Done = $false; Error = $null; Result = $null; Url = $readmeUrl })
            $dlRunspace = [runspacefactory]::CreateRunspace()
            $dlRunspace.Open()
            $dlPs = [powershell]::Create()
            $dlPs.Runspace = $dlRunspace
            [void]$dlPs.AddScript({
                param($state)
                try {
                    $req = [System.Net.HttpWebRequest]::Create($state.Url)
                    $req.Timeout = 10000
                    $req.ReadWriteTimeout = 10000
                    $req.UserAgent = "Mozilla/5.0"
                    $resp = $req.GetResponse()
                    $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
                    $state.Result = $reader.ReadToEnd()
                    $reader.Close()
                    $resp.Close()
                } catch {
                    $state.Error = $_.Exception.Message
                } finally {
                    $state.Done = $true
                }
            }).AddArgument($sync)
            [void]$dlPs.BeginInvoke()

            $deadline = [DateTime]::UtcNow.AddSeconds(15)
            while (-not $sync.Done -and [DateTime]::UtcNow -lt $deadline) {
                [System.Windows.Forms.Application]::DoEvents()
                Start-Sleep -Milliseconds 50
            }
            try { $dlPs.Stop() } catch {}
            try { $dlPs.Dispose(); $dlRunspace.Dispose() } catch {}

            if (-not $sync.Done) { throw "Waktu unduh habis (15 detik)." }
            if ($sync.Error) { throw $sync.Error }
            $downloaded = $sync.Result
            
            if ([string]::IsNullOrWhiteSpace($downloaded) -or $downloaded.Length -lt 50) { throw "Konten kosong." }

            Set-Content -Path $cacheFile -Value $downloaded -Encoding UTF8
            
            $downloaded = & $extractHtml $downloaded
            $webBrowser.DocumentText = $downloaded
            $lblStatus.Text = "Berhasil diunduh dan diekstrak."
            $btnUpdate.Enabled = $true
        } catch {
            $lblStatus.Text = "Gagal memuat. Menampilkan versi offline."
            
            $fallbackHtml = @"
<html>
<head>
<style>
body { font-family: 'Segoe UI', sans-serif; padding: 20px; }
h1 { color: #8b12ae; }
</style>
</head>
<body>
    <h1>Process RAM Killer</h1>
    <img src="https://via.placeholder.com/600x200/8b12ae/ffffff?text=Process+RAM+Killer" style="max-width:100%; border-radius:10px;">
    <p>Gagal memuat Readme dari internet dan tidak ada cache. Pastikan koneksi internet aktif.</p>
</body>
</html>
"@
            $webBrowser.DocumentText = $fallbackHtml
            $btnUpdate.Enabled = $true
        }
    }

    $btnUpdate.Add_Click({ & $loadContent $true })
    & $loadContent $false

    [void]$readmeForm.ShowDialog()
    $readmeForm.Dispose()
}


function Show-ExceptionsForm {
    $excForm = New-Object System.Windows.Forms.Form
    $excForm.Text = "Kelola Pengecualian"
    $excForm.Size = New-Object System.Drawing.Size(500, 350)
    $excForm.StartPosition = "CenterParent"
    try { $excForm.Icon = $script:AppIcon } catch {}

    $lvExc = New-Object System.Windows.Forms.ListView
    $lvExc.Dock = "Top"
    $lvExc.Height = 250
    $lvExc.View = "Details"
    $lvExc.FullRowSelect = $true
    $lvExc.GridLines = $true
    [void]$lvExc.Columns.Add("PID", 60)
    [void]$lvExc.Columns.Add("Nama Proses", 200)
    [void]$lvExc.Columns.Add("Tipe", 100)
    $excForm.Controls.Add($lvExc)

    $allExcluded = @()
    if ($script:ExcludedProcessInfo) {
        foreach ($k in $script:ExcludedProcessInfo.Keys) {
            $allExcluded += [PSCustomObject]@{ Pid = $k; Name = $script:ExcludedProcessInfo[$k]; Type = "Monitoring" }
        }
    }
    if ($script:AutoKillExemptInfo) {
        foreach ($k in $script:AutoKillExemptInfo.Keys) {
            if (-not $script:ExcludedProcessInfo.ContainsKey($k)) {
                $allExcluded += [PSCustomObject]@{ Pid = $k; Name = $script:AutoKillExemptInfo[$k]; Type = "Autokill" }
            }
        }
    }

    foreach ($item in $allExcluded) {
        $li = New-Object System.Windows.Forms.ListViewItem($item.Pid)
        [void]$li.SubItems.Add($item.Name)
        [void]$li.SubItems.Add($item.Type)
        [void]$lvExc.Items.Add($li)
    }

    $pnlBottom = New-Object System.Windows.Forms.Panel
    $pnlBottom.Dock = "Bottom"
    $pnlBottom.Height = 50
    $excForm.Controls.Add($pnlBottom)

    $btnRemove = New-Object System.Windows.Forms.Button
    $btnRemove.Text = "Hapus Pengecualian Terpilih"
    $btnRemove.Location = New-Object System.Drawing.Point(10, 10)
    $btnRemove.Size = New-Object System.Drawing.Size(200, 30)
    $btnRemove.Add_Click({
        if ($lvExc.SelectedItems.Count -eq 0) { return }
        foreach ($sel in $lvExc.SelectedItems) {
            $pidToRemove = [int]$sel.Text
            if ($script:ExcludedProcessInfo.ContainsKey($pidToRemove)) {
                $script:ExcludedProcessInfo.Remove($pidToRemove)
                [void]$script:ExcludedProcessPids.Remove($pidToRemove)
            }
            if ($script:AutoKillExemptInfo.ContainsKey($pidToRemove)) {
                $script:AutoKillExemptInfo.Remove($pidToRemove)
                [void]$script:AutoKillExemptPids.Remove($pidToRemove)
            }
            $lvExc.Items.Remove($sel)
        }
    })
    $pnlBottom.Controls.Add($btnRemove)

    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Tutup"
    $btnClose.Location = New-Object System.Drawing.Point(400, 10)
    $btnClose.Size = New-Object System.Drawing.Size(80, 30)
    $btnClose.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $pnlBottom.Controls.Add($btnClose)
    
    $excForm.AcceptButton = $btnClose
    [void]$excForm.ShowDialog()
}

function Add-DummyWarningLogs {
    $dir = Split-Path $script:WarningStatsCsvPath -Parent
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    
    if (-not (Test-Path $script:WarningStatsCsvPath)) {
        "Timestamp,Type" | Set-Content -Path $script:WarningStatsCsvPath -Encoding UTF8
    }

    $now = Get-Date
    $logs = @(
        "$($now.AddMinutes(-5).ToString('yyyy-MM-dd HH:mm:ss')),CPU",
        "$($now.AddMinutes(-10).ToString('yyyy-MM-dd HH:mm:ss')),RAM",
        "$($now.AddMinutes(-15).ToString('yyyy-MM-dd HH:mm:ss')),Disk",
        "$($now.AddMinutes(-20).ToString('yyyy-MM-dd HH:mm:ss')),Lag",
        "$($now.AddMinutes(-25).ToString('yyyy-MM-dd HH:mm:ss')),Korelasi"
    )
    foreach ($log in $logs) {
        Add-Content -Path $script:WarningStatsCsvPath -Value $log -Encoding UTF8
    }
    Write-Host "5 log dummy berhasil ditambahkan." -ForegroundColor Green
}
function Show-StatsForm {
    $statForm = New-Object System.Windows.Forms.Form
    $statForm.Text = "Statistik Peringatan (Database)"
    $statForm.Size = New-Object System.Drawing.Size(520, 420)
    $statForm.StartPosition = "CenterParent"
    try { $statForm.Icon = $script:AppIcon } catch {}

    $lvStats = New-Object System.Windows.Forms.ListView
    $lvStats.Dock = "Fill"
    $lvStats.View = "Details"
    $lvStats.FullRowSelect = $true
    $lvStats.GridLines = $true
    $lvStats.Font = New-Object System.Drawing.Font("Segoe UI", 10)
    [void]$lvStats.Columns.Add("Kategori Peringatan", 200)
    [void]$lvStats.Columns.Add("Jumlah Kejadian", 100)
    $statForm.Controls.Add($lvStats)

    $pnlTop = New-Object System.Windows.Forms.Panel
    $pnlTop.Dock = "Top"
    $pnlTop.Height = 40
    $statForm.Controls.Add($pnlTop)

    $lblRange = New-Object System.Windows.Forms.Label
    $lblRange.Text = "Rentang waktu:"
    $lblRange.Location = New-Object System.Drawing.Point(10, 10)
    $lblRange.AutoSize = $true
    $pnlTop.Controls.Add($lblRange)

    $cmbRange = New-Object System.Windows.Forms.ComboBox
    $cmbRange.DropDownStyle = "DropDownList"
    $cmbRange.Location = New-Object System.Drawing.Point(110, 7)
    $cmbRange.Width = 130
    [void]$cmbRange.Items.AddRange(@("Semua", "1 Menit", "10 Menit", "1 Jam", "1 Hari", "1 Minggu"))
    $cmbRange.SelectedIndex = 0
    $pnlTop.Controls.Add($cmbRange)

    $pnlBottom = New-Object System.Windows.Forms.Panel
    $pnlBottom.Dock = "Bottom"
    $pnlBottom.Height = 40
    $statForm.Controls.Add($pnlBottom)

    $btnReset = New-Object System.Windows.Forms.Button
    $btnReset.Text = "Reset Statistik"
    $btnReset.Location = New-Object System.Drawing.Point(10, 5)
    $btnReset.Size = New-Object System.Drawing.Size(120, 30)
    $btnReset.BackColor = [System.Drawing.Color]::LightCoral
    $pnlBottom.Controls.Add($btnReset)

    $lblStatus = New-Object System.Windows.Forms.Label
    $lblStatus.Text = "Total keseluruhan: 0"
    $lblStatus.Location = New-Object System.Drawing.Point(140, 10)
    $lblStatus.AutoSize = $true
    $pnlBottom.Controls.Add($lblStatus)

    # Fungsi internal untuk memuat data dari Registry
    $loadStats = {
        $lvStats.Items.Clear()
        $statsPath = "HKCU:\Software\ProcessRAMKiller\Stats"
        $total = 0
        $range = $cmbRange.SelectedItem.ToString()
        $cutoff = $null
        if ($range -eq "1 Menit") { $cutoff = (Get-Date).AddMinutes(-1) }
        elseif ($range -eq "10 Menit") { $cutoff = (Get-Date).AddMinutes(-10) }
        elseif ($range -eq "1 Jam") { $cutoff = (Get-Date).AddHours(-1) }
        elseif ($range -eq "1 Hari") { $cutoff = (Get-Date).AddDays(-1) }
        elseif ($range -eq "1 Minggu") { $cutoff = (Get-Date).AddDays(-7) }

        $entries = @()
        if ($null -eq $cutoff) {
            if (Test-Path $statsPath) {
                try {
                    $props = Get-ItemProperty -Path $statsPath -ErrorAction Stop
                    $entries = @($props.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { [PSCustomObject]@{ Type = $_.Name; Count = [int]$_.Value } })
                } catch {}
            }
        } else {
            $counts = @{}
            if (Test-Path $script:WarningStatsCsvPath) {
                try {
                    foreach ($line in (Get-Content -Path $script:WarningStatsCsvPath)) {
                        $parts = $line -split ","
                        if ($parts.Count -lt 2 -or $parts[0].Trim() -eq "Timestamp") { continue }
                        try { $ts = [datetime]::ParseExact($parts[0].Trim(), "yyyy-MM-dd HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture) } catch { continue }
                        if ($ts -ge $cutoff) {
                            $t = $parts[1].Trim()
                            if ($counts.ContainsKey($t)) { $counts[$t] = [int]$counts[$t] + 1 } else { $counts[$t] = 1 }
                        }
                    }
                } catch {}
            }
            $entries = @($counts.GetEnumerator() | ForEach-Object { [PSCustomObject]@{ Type = [string]$_.Key; Count = [int]$_.Value } })
        }

        foreach ($e in ($entries | Sort-Object Type)) {
            $total += $e.Count
            $li = New-Object System.Windows.Forms.ListViewItem($e.Type)
            [void]$li.SubItems.Add("$($e.Count) kali")
            if ($e.Type -match "CPU") { $li.ForeColor = [System.Drawing.Color]::DarkRed }
            elseif ($e.Type -match "RAM") { $li.ForeColor = [System.Drawing.Color]::Purple }
            elseif ($e.Type -match "Disk") { $li.ForeColor = [System.Drawing.Color]::DarkOrange }
            elseif ($e.Type -match "Lag") { $li.ForeColor = [System.Drawing.Color]::DodgerBlue }
            elseif ($e.Type -match "Korelasi") { $li.ForeColor = [System.Drawing.Color]::DarkMagenta }
            elseif ($e.Type -match "Autokill") { $li.ForeColor = [System.Drawing.Color]::Red }
            [void]$lvStats.Items.Add($li)
        }

        if ($entries.Count -eq 0) {
            $li = New-Object System.Windows.Forms.ListViewItem("(tidak ada kejadian dalam rentang ini)")
            $li.ForeColor = [System.Drawing.Color]::Gray
            [void]$lvStats.Items.Add($li)
        }
        $lblStatus.Text = "Total: $total peringatan ($range)"
    }

    # Event handler tombol reset
    $btnReset.Add_Click({
        $statsPath = "HKCU:\Software\ProcessRAMKiller\Stats"
        if (Test-Path $statsPath) {
            $confirm = [System.Windows.Forms.MessageBox]::Show("Yakin ingin menghapus semua data statistik?", "Konfirmasi Reset", "YesNo", "Question")
            if ($confirm -eq "Yes") {
                Remove-Item -Path $statsPath -Recurse -Force -ErrorAction SilentlyContinue
                try { Remove-Item -LiteralPath $script:WarningStatsCsvPath -Force -ErrorAction SilentlyContinue } catch {}
                & $loadStats
            }
        }
    })

    # Panggil load saat form dibuka
    $cmbRange.Add_SelectedIndexChanged({
        try {
            $statForm.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
            $lvStats.Items.Clear()
            $lblStatus.Text = "Memuat statistik ($($cmbRange.SelectedItem))..."
            $lblStatus.ForeColor = [System.Drawing.Color]::DodgerBlue
            [System.Windows.Forms.Application]::DoEvents()
            & $loadStats
        } finally {
            $statForm.Cursor = [System.Windows.Forms.Cursors]::Default
            $lblStatus.ForeColor = [System.Drawing.SystemColors]::ControlText
        }
    })
    & $loadStats

    [void]$statForm.ShowDialog()
    $statForm.Dispose()
}
# === PATCH MENU ATAS END ===




# =========================================================================
# === PATCH MENU ATAS START ===
# =========================================================================






# Pasang event handler MENGGUNAKAN FUNGSI PEMBUNGKUS





# ------ Menu "Tampilan": toggle tampil/sembunyikan tiap grafik, plus toggle
# ------ grafik memory realtime di ikon system tray.
$menuItemView = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemView.Text = "Tampilan"

$menuItemMemGraph = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemMemGraph.Text = "Grafik Memory"
$menuItemMemGraph.CheckOnClick = $true
$menuItemMemGraph.Checked = $true
[void]$menuItemView.DropDownItems.Add($menuItemMemGraph)

$menuItemCpuGraph = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemCpuGraph.Text = "Grafik CPU"
$menuItemCpuGraph.CheckOnClick = $true
$menuItemCpuGraph.Checked = $true
[void]$menuItemView.DropDownItems.Add($menuItemCpuGraph)

$menuItemDiskIoGraph = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemDiskIoGraph.Text = "Grafik Disk Read/Write"
$menuItemDiskIoGraph.CheckOnClick = $true
$menuItemDiskIoGraph.Checked = $true
[void]$menuItemView.DropDownItems.Add($menuItemDiskIoGraph)

[void]$menuItemView.DropDownItems.Add("-")

$menuItemTaskbarMemIcon = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemTaskbarMemIcon.Text = "Grafik Memory Realtime di Tray"
$menuItemTaskbarMemIcon.CheckOnClick = $true
$menuItemTaskbarMemIcon.Checked = $false

# Sinkronisasi Menu Tampilan dengan Menu Tray & Timer
$menuItemTaskbarMemIcon.Add_CheckedChanged({
    try {
        Save-Setting -Name "ShowTrayMem" -Value ([int]$menuItemTaskbarMemIcon.Checked)
        
        # Sinkronkan ke menu klik-kanan tray
        if ($script:trayItemMemToggle) {
            $script:trayItemMemToggle.Checked = $menuItemTaskbarMemIcon.Checked
        }
        
        # Nyalakan / Matikan Timer Grafik
        if (Get-Command Update-TrayMemoryIcon -ErrorAction SilentlyContinue) {
            if ($menuItemTaskbarMemIcon.Checked) {
                $script:TrayGraphTimer.Start()
                Update-TrayMemoryIcon
            } else {
                $script:TrayGraphTimer.Stop()
                if ($null -ne $script:notifyIcon -and $null -ne $script:AppIcon) {
                    if ($null -ne $script:notifyIcon.Icon -and $script:notifyIcon.Icon -ne $script:AppIcon) { $script:notifyIcon.Icon.Dispose() }
                    $script:notifyIcon.Icon = $script:AppIcon
                    $script:notifyIcon.Text = "Process RAM Killer - monitoring aktif"
                }
            }
        }
    } catch {}
})
[void]$menuItemView.DropDownItems.Add($menuItemTaskbarMemIcon)

$menuStrip.Items.Add($menuItemView) | Out-Null
# --- Menu Preferensi ---
$menuItemPrefs = New-Object System.Windows.Forms.ToolStripMenuItem
$menuItemPrefs.Text = "Preferensi"
$menuItemPrefs.Add_Click({ 
    Show-PreferencesForm 
    # Setelah disimpan, perbarui label di Tab 3 secara langsung
    $newThresh = [int](Get-SavedSetting -Name "AutoKillThreshold" -Default 3)
    if ($chkAutoKillSuspect) {
        $chkAutoKillSuspect.Text = "Aktifkan Autokill Tersangka Tab Browser -- setelah $($newThresh)x balon notifikasi"
    }
})
$menuStrip.Items.Add($menuItemPrefs) | Out-Null

# ------ Toggle tampil/sembunyi tiap grafik + resize window mengikuti --
# ------ sebelumnya ketiga checkbox ini TIDAK tersambung ke apa pun, jadi
# ------ mencentang/menghapus centang di sini tidak mengubah apa-apa di layar.
# ------ Update-GraphSidebarSize didefinisikan belakangan di script, tapi aman
# ------ dipanggil dari sini karena handler baru benar-benar jalan saat user
# ------ mengklik, bukan saat baris ini dieksekusi.
$menuItemMemGraph.Add_CheckedChanged({
    try { 
# =========================================================================
# === PATCH REGISTRY SAVE EVENTS START ===
# Simpan pengaturan secara otomatis setiap kali user mengubah kontrol
# =========================================================================
$menuItemMemGraph.Add_CheckedChanged({ Save-Setting -Name "ShowMemGraph" -Value ([int]$menuItemMemGraph.Checked) })
$menuItemCpuGraph.Add_CheckedChanged({ Save-Setting -Name "ShowCpuGraph" -Value ([int]$menuItemCpuGraph.Checked) })
$menuItemDiskIoGraph.Add_CheckedChanged({ Save-Setting -Name "ShowDiskGraph" -Value ([int]$menuItemDiskIoGraph.Checked) })

if ($script:trayItemMemToggle) {
    
}

# ComboBox sudah memiliki event handler dari script asli, kita hanya memastikan Save-Setting-nya jalan


# === PATCH REGISTRY SAVE EVENTS END ===
    if (Get-Command Update-GraphSidebarSize -ErrorAction SilentlyContinue) { Update-GraphSidebarSize } } catch {}
})
$menuItemCpuGraph.Add_CheckedChanged({
    try { if (Get-Command Update-GraphSidebarSize -ErrorAction SilentlyContinue) { Update-GraphSidebarSize } } catch {}
})
$menuItemDiskIoGraph.Add_CheckedChanged({
    try { if (Get-Command Update-GraphSidebarSize -ErrorAction SilentlyContinue) { Update-GraphSidebarSize } } catch {}
})
$form.Controls.Add($menuStrip)
$form.MainMenuStrip = $menuStrip

# ------ Banner peringatan sistem berat: selalu tampil di atas, terlepas dari tab mana yang aktif
$pnlBanner = New-Object System.Windows.Forms.Panel
$pnlBanner.Location = New-Object System.Drawing.Point(10, 38)
$pnlBanner.Size = New-Object System.Drawing.Size(565, 34)
$pnlBanner.BackColor = [System.Drawing.Color]::FromArgb(220, 245, 220)
$form.Controls.Add($pnlBanner)

$lblBanner = New-Object System.Windows.Forms.Label
$lblBanner.Text = "Monitoring sistem: Normal"
$lblBanner.Dock = "Fill"
$lblBanner.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
$lblBanner.Padding = New-Object System.Windows.Forms.Padding(10, 0, 0, 0)
$lblBanner.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
$lblBanner.ForeColor = [System.Drawing.Color]::DarkGreen
$pnlBanner.Controls.Add($lblBanner)

# ------ TabControl utama
$tabControl = New-Object System.Windows.Forms.TabControl
$tabControl.Location = New-Object System.Drawing.Point(10, 80)
$tabControl.Size = New-Object System.Drawing.Size(565, 555)
$form.Controls.Add($tabControl)

$tabPage1 = New-Object System.Windows.Forms.TabPage
$tabPage1.Text = "Browser Process Killer"
$tabControl.Controls.Add($tabPage1)

$tabPage2 = New-Object System.Windows.Forms.TabPage
$tabPage2.Text = "Top Proses (Semua)"
$tabControl.Controls.Add($tabPage2)

$tabPage3 = New-Object System.Windows.Forms.TabPage
$tabPage3.Text = "Monitor Sistem"
$tabControl.Controls.Add($tabPage3)

$tabPage4 = New-Object System.Windows.Forms.TabPage
$tabPage4.Text = "Monitor Disk"
$tabControl.Controls.Add($tabPage4)


# ------ Scan otomatis setiap kali user berpindah ke Tab 1 atau Tab 2 ------
$script:TabSwitchScanning = $false
$tabControl.Add_SelectedIndexChanged({
    if ($script:TabSwitchScanning) { return }
    if ($tabControl.SelectedTab -eq $tabPage1 -or $tabControl.SelectedTab -eq $tabPage2) {
        $script:TabSwitchScanning = $true
        try {
            if ($tabControl.SelectedTab -eq $tabPage1) { Scan-BrowserProcesses }
            elseif ($tabControl.SelectedTab -eq $tabPage2) { Scan-TopProcesses }
        } finally {
            $script:TabSwitchScanning = $false
        }
    }
})

# =========================================================================
# ==================== TAB 1: BROWSER PROCESS KILLER (PID via WMI) =======
# ==== Chrome, Edge, Firefox - deteksi proses Tab & Ekstensi per browser ====
# =========================================================================

$lblMin = New-Object System.Windows.Forms.Label
$lblMin.Text = "RAM Minimal (MB):"
$lblMin.Location = New-Object System.Drawing.Point(15, 20)
$lblMin.AutoSize = $true
$tabPage1.Controls.Add($lblMin)

$numMin = New-Object System.Windows.Forms.NumericUpDown
$numMin.Location = New-Object System.Drawing.Point(140, 18)
$numMin.Width = 80
$numMin.Minimum = 0
$numMin.Maximum = 100000
$numMin.Value = 50
$tabPage1.Controls.Add($numMin)

$lblMax = New-Object System.Windows.Forms.Label
$lblMax.Text = "RAM Maksimal (MB):"
$lblMax.Location = New-Object System.Drawing.Point(240, 20)
$lblMax.AutoSize = $true
$tabPage1.Controls.Add($lblMax)

$numMax = New-Object System.Windows.Forms.NumericUpDown
$numMax.Location = New-Object System.Drawing.Point(375, 18)
$numMax.Width = 80
$numMax.Minimum = 0
$numMax.Maximum = 100000
$numMax.Value = 8192
$tabPage1.Controls.Add($numMax)

# ------ Pilih browser mana saja yang mau ikut di-scan
$lblBrowserFilter = New-Object System.Windows.Forms.Label
$lblBrowserFilter.Text = "Browser:"
$lblBrowserFilter.Location = New-Object System.Drawing.Point(15, 53)
$lblBrowserFilter.AutoSize = $true
$tabPage1.Controls.Add($lblBrowserFilter)

$chkChrome = New-Object System.Windows.Forms.CheckBox
$chkChrome.Text = "Chrome"
$chkChrome.Location = New-Object System.Drawing.Point(80, 51)
$chkChrome.AutoSize = $true
$chkChrome.Checked = $true
$chkChrome.ForeColor = $script:BrowserTextColors["Chrome"]
$chkChrome.Font = New-Object System.Drawing.Font($chkChrome.Font, [System.Drawing.FontStyle]::Bold)
$tabPage1.Controls.Add($chkChrome)

$chkEdge = New-Object System.Windows.Forms.CheckBox
$chkEdge.Text = "Edge"
$chkEdge.Location = New-Object System.Drawing.Point(175, 51)
$chkEdge.AutoSize = $true
$chkEdge.Checked = $true
$chkEdge.ForeColor = $script:BrowserTextColors["Edge"]
$chkEdge.Font = New-Object System.Drawing.Font($chkEdge.Font, [System.Drawing.FontStyle]::Bold)
$tabPage1.Controls.Add($chkEdge)

$chkFirefox = New-Object System.Windows.Forms.CheckBox
$chkFirefox.Text = "Firefox"
$chkFirefox.Location = New-Object System.Drawing.Point(255, 51)
$chkFirefox.AutoSize = $true
$chkFirefox.Checked = $true
$chkFirefox.ForeColor = $script:BrowserTextColors["Firefox"]
$chkFirefox.Font = New-Object System.Drawing.Font($chkFirefox.Font, [System.Drawing.FontStyle]::Bold)
$tabPage1.Controls.Add($chkFirefox)

$btnScan = New-Object System.Windows.Forms.Button
$btnScan.Text = "Scan Proses"
$btnScan.Location = New-Object System.Drawing.Point(15, 82)
$btnScan.Size = New-Object System.Drawing.Size(120, 32)
$tabPage1.Controls.Add($btnScan)

$btnSelectAll = New-Object System.Windows.Forms.Button
$btnSelectAll.Text = "Pilih Semua"
$btnSelectAll.Location = New-Object System.Drawing.Point(145, 82)
$btnSelectAll.Size = New-Object System.Drawing.Size(110, 32)
$tabPage1.Controls.Add($btnSelectAll)

$btnUnselectAll = New-Object System.Windows.Forms.Button
$btnUnselectAll.Text = "Batal Pilih"
$btnUnselectAll.Location = New-Object System.Drawing.Point(265, 82)
$btnUnselectAll.Size = New-Object System.Drawing.Size(110, 32)
$tabPage1.Controls.Add($btnUnselectAll)

$clb = New-Object System.Windows.Forms.CheckedListBox
$clb.Location = New-Object System.Drawing.Point(15, 120)
$clb.Size = New-Object System.Drawing.Size(535, 278)
$clb.CheckOnClick = $true
$clb.Font = New-Object System.Drawing.Font("Consolas", 9)
$clb.DrawMode = [System.Windows.Forms.DrawMode]::OwnerDrawFixed
$clb.ItemHeight = 20
$tabPage1.Controls.Add($clb)

# ------ Owner-draw: warnai latar tiap baris sesuai browsernya (lihat
# ------ $script:BrowserColors), lalu gambar ulang checkbox dan teksnya
# ------ manual karena OwnerDrawFixed melepas rendering bawaan CheckedListBox.
$clb.Add_DrawItem({
    param($eventSender, $e)
    if ($e.Index -lt 0) { return }

    $itemText = $clb.Items[$e.Index].ToString()
    $browserName = $script:ProcessBrowserMap[$itemText]

    $bgColor = [System.Drawing.SystemColors]::Window
    if ($browserName -and $script:BrowserColors.ContainsKey($browserName)) {
        $bgColor = $script:BrowserColors[$browserName]
    }

    $brush = New-Object System.Drawing.SolidBrush($bgColor)
    $e.Graphics.FillRectangle($brush, $e.Bounds)
    $brush.Dispose()

    $isSelected = (($e.State -band [System.Windows.Forms.DrawItemState]::Selected) -ne 0)
    if ($isSelected) {
        $selPen = New-Object System.Drawing.Pen([System.Drawing.Color]::DodgerBlue, 2)
        $selRect = New-Object System.Drawing.Rectangle($e.Bounds.X + 1, $e.Bounds.Y + 1, $e.Bounds.Width - 3, $e.Bounds.Height - 3)
        $e.Graphics.DrawRectangle($selPen, $selRect)
        $selPen.Dispose()
    }

    $checkBounds = New-Object System.Drawing.Rectangle($e.Bounds.X + 2, $e.Bounds.Y + 2, 16, 16)
    if ($clb.GetItemChecked($e.Index)) {
        [System.Windows.Forms.CheckBoxRenderer]::DrawCheckBox($e.Graphics, (New-Object System.Drawing.Point($checkBounds.X, $checkBounds.Y)), [System.Windows.Forms.VisualStyles.CheckBoxState]::CheckedNormal)
    } else {
        [System.Windows.Forms.CheckBoxRenderer]::DrawCheckBox($e.Graphics, (New-Object System.Drawing.Point($checkBounds.X, $checkBounds.Y)), [System.Windows.Forms.VisualStyles.CheckBoxState]::UncheckedNormal)
    }

    $textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::Black)
    $textPoint = New-Object System.Drawing.PointF($e.Bounds.X + 22, $e.Bounds.Y + 2)
    $e.Graphics.DrawString($itemText, $e.Font, $textBrush, $textPoint)
    $textBrush.Dispose()

    $e.DrawFocusRectangle()
})

$btnKill = New-Object System.Windows.Forms.Button
$btnKill.Text = "Kill Proses Terpilih"
$btnKill.Location = New-Object System.Drawing.Point(15, 406)
$btnKill.Size = New-Object System.Drawing.Size(180, 36)
$btnKill.BackColor = [System.Drawing.Color]::IndianRed
$btnKill.ForeColor = [System.Drawing.Color]::White
$tabPage1.Controls.Add($btnKill)

# ------ "Buka Proses": pakai baris yang DI-KLIK/DISOROT (SelectedItem), bukan
# ------ yang dicentang -- karena ini aksi "lihat satu proses", bukan aksi massal.
$btnOpenProcess1 = New-Object System.Windows.Forms.Button
$btnOpenProcess1.Text = "Buka Proses Terpilih"
$btnOpenProcess1.Location = New-Object System.Drawing.Point(205, 406)
$btnOpenProcess1.Size = New-Object System.Drawing.Size(180, 36)
$tabPage1.Controls.Add($btnOpenProcess1)

# ------ "Tidak Kena Autokill": membebaskan PID terpilih dari Autokill di tab
# ------ Monitor Sistem. Target = baris yang DICENTANG (bisa banyak); kalau tidak
# ------ ada yang dicentang, pakai baris yang DISOROT. PID tetap dipantau &
# ------ tetap bisa memicu warning -- yang dilewati cuma eksekusi Autokill.
$btnNoAutokill = New-Object System.Windows.Forms.Button
$btnNoAutokill.Text = "Tidak Kena Autokill"
$btnNoAutokill.Location = New-Object System.Drawing.Point(395, 406)
$btnNoAutokill.Size = New-Object System.Drawing.Size(155, 36)
$tabPage1.Controls.Add($btnNoAutokill)

$tipTab1 = New-Object System.Windows.Forms.ToolTip
$tipTab1.SetToolTip($btnNoAutokill, "Bebaskan proses (PID) yang dicentang/disorot dari Autokill di Monitor Sistem. Tetap dipantau & tetap bisa memicu warning, hanya tidak di-kill otomatis. Bisa dicabut lewat menu 'Kelola Pengecualian'.")
$tipTab1.SetToolTip($clb, "Warna baris menandai browser: biru = Chrome, hijau toska = Edge, oranye = Firefox.")

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = "Siap. Klik 'Scan Proses' untuk mencari proses TAB/Ekstensi Chrome, Edge, dan Firefox."
$lblStatus.Location = New-Object System.Drawing.Point(15, 450)
$lblStatus.Size = New-Object System.Drawing.Size(535, 70)
$lblStatus.ForeColor = [System.Drawing.Color]::DimGray
$tabPage1.Controls.Add($lblStatus)

$btnNoAutokill.Add_Click({
    $targets = @()
    foreach ($item in $clb.CheckedItems) {
        $tid = $script:ProcessMap[$item.ToString()]
        if ($tid) { $targets += [int]$tid }
    }
    if ($targets.Count -eq 0 -and $clb.SelectedItem) {
        $tid = $script:ProcessMap[$clb.SelectedItem.ToString()]
        if ($tid) { $targets += [int]$tid }
    }
    if ($targets.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show($form, "Centang (atau sorot) dulu proses yang mau dibebaskan dari Autokill.", "Belum Ada yang Dipilih",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }

    $added = 0
    $already = 0
    foreach ($tid in ($targets | Select-Object -Unique)) {
        if ($script:AutoKillExemptPids.Contains($tid)) { $already++; continue }
        $tname = ""
        try { $tname = (Get-Process -Id $tid -ErrorAction Stop).ProcessName } catch { continue }
        [void]$script:AutoKillExemptPids.Add($tid)
        $script:AutoKillExemptInfo[$tid] = $tname
        $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [AUTOKILL] '$tname' (PID $tid) dibebaskan dari Autokill (dari tab Browser Process Killer). Tetap dipantau.")
        $added++
    }

    # ------ Scan ulang supaya penanda "Bebas autokill" muncul di baris-barisnya
    Scan-BrowserProcesses
    $lblStatus.Text = "$added proses dibebaskan dari Autokill" + $(if ($already -gt 0) { " ($already sudah dibebaskan sebelumnya)" } else { "" }) + ". Tetap dipantau di Monitor Sistem, hanya tidak di-kill otomatis. Cabut lewat menu 'Kelola Pengecualian'."
    $lblStatus.ForeColor = [System.Drawing.Color]::ForestGreen
})

$btnOpenProcess1.Add_Click({
    if (-not $clb.SelectedItem) {
        [System.Windows.Forms.MessageBox]::Show("Klik salah satu baris di daftar dulu (untuk menyorotnya), baru klik 'Buka Proses Terpilih'.", "Belum Ada yang Disorot",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    $procId = $script:ProcessMap[$clb.SelectedItem.ToString()]
    if (-not $procId) { return }
    $procName = ""
    try { $procName = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch {}
    Open-ProcessWindow -ProcessId $procId -ProcessName $procName -RequireTabOrExtension $true
})


# =========================================================================
# === PATCH PREFERENSI START ===
# =========================================================================
function Show-PreferencesForm {
    $prefForm = New-Object System.Windows.Forms.Form
    $prefForm.Text = "Preferensi"
    $prefForm.Size = New-Object System.Drawing.Size(480, 320)
    $prefForm.StartPosition = "CenterParent"
    $prefForm.FormBorderStyle = "FixedDialog"
    $prefForm.MaximizeBox = $false
    $prefForm.MinimizeBox = $false
    try { $prefForm.Icon = $script:AppIcon } catch {}

    $defaultPath = [Environment]::GetFolderPath("MyPictures")
    
    # --- Pengaturan Screenshot ---
    $lblScreenshot = New-Object System.Windows.Forms.Label
    $lblScreenshot.Text = "Lokasi Simpan Screenshot Grafik:"
    $lblScreenshot.Location = New-Object System.Drawing.Point(15, 20)
    $lblScreenshot.AutoSize = $true
    $prefForm.Controls.Add($lblScreenshot)

    $txtScreenshotPath = New-Object System.Windows.Forms.TextBox
    $txtScreenshotPath.Location = New-Object System.Drawing.Point(15, 45)
    $txtScreenshotPath.Size = New-Object System.Drawing.Size(350, 20)
    $txtScreenshotPath.Text = (Get-SavedSetting -Name "ScreenshotPath" -Default $defaultPath)
    $prefForm.Controls.Add($txtScreenshotPath)

    $btnBrowseScreenshot = New-Object System.Windows.Forms.Button
    $btnBrowseScreenshot.Text = "Pilih..."
    $btnBrowseScreenshot.Location = New-Object System.Drawing.Point(375, 43)
    $btnBrowseScreenshot.Size = New-Object System.Drawing.Size(70, 24)
    $btnBrowseScreenshot.Add_Click({
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog
        $fb.Description = "Pilih folder untuk menyimpan Screenshot Grafik"
        if (Test-Path $txtScreenshotPath.Text) { $fb.SelectedPath = $txtScreenshotPath.Text }
        if ($fb.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtScreenshotPath.Text = $fb.SelectedPath
        }
    })
    $prefForm.Controls.Add($btnBrowseScreenshot)

    # --- Pengaturan GIF ---
    $lblGif = New-Object System.Windows.Forms.Label
    $lblGif.Text = "Lokasi Simpan Rekaman Grafik (GIF):"
    $lblGif.Location = New-Object System.Drawing.Point(15, 85)
    $lblGif.AutoSize = $true
    $prefForm.Controls.Add($lblGif)

    $txtGifPath = New-Object System.Windows.Forms.TextBox
    $txtGifPath.Location = New-Object System.Drawing.Point(15, 110)
    $txtGifPath.Size = New-Object System.Drawing.Size(350, 20)
    $txtGifPath.Text = (Get-SavedSetting -Name "GifPath" -Default $defaultPath)
    $prefForm.Controls.Add($txtGifPath)

    $btnBrowseGif = New-Object System.Windows.Forms.Button
    $btnBrowseGif.Text = "Pilih..."
    $btnBrowseGif.Location = New-Object System.Drawing.Point(375, 108)
    $btnBrowseGif.Size = New-Object System.Drawing.Size(70, 24)
    $btnBrowseGif.Add_Click({
        $fb = New-Object System.Windows.Forms.FolderBrowserDialog
        $fb.Description = "Pilih folder untuk menyimpan Rekaman Grafik (GIF)"
        if (Test-Path $txtGifPath.Text) { $fb.SelectedPath = $txtGifPath.Text }
        if ($fb.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtGifPath.Text = $fb.SelectedPath
        }
    })
    $prefForm.Controls.Add($btnBrowseGif)

    # --- Pengaturan Autokill Threshold ---
    $lblAutoKillPref = New-Object System.Windows.Forms.Label
    $lblAutoKillPref.Text = "Autokill Tersangka setelah:"
    $lblAutoKillPref.Location = New-Object System.Drawing.Point(15, 185)
    $lblAutoKillPref.AutoSize = $true
    $prefForm.Controls.Add($lblAutoKillPref)

    $cmbAutoKillPref = New-Object System.Windows.Forms.ComboBox
    $cmbAutoKillPref.DropDownStyle = "DropDownList"
    $cmbAutoKillPref.Location = New-Object System.Drawing.Point(190, 182)
    $cmbAutoKillPref.Width = 70
    $cmbAutoKillPref.Items.AddRange(@("3x", "5x", "10x"))
    
    # Muat nilai dari registry (default 3x)
    $savedThresh = [int](Get-SavedSetting -Name "AutoKillThreshold" -Default 3)
    $threshString = "${savedThresh}x"
    if ($cmbAutoKillPref.Items.Contains($threshString)) {
        $cmbAutoKillPref.SelectedItem = $threshString
    } else {
        $cmbAutoKillPref.SelectedIndex = 0
    }
    $prefForm.Controls.Add($cmbAutoKillPref)

    $lblAutoKillSuffixPref = New-Object System.Windows.Forms.Label
    $lblAutoKillSuffixPref.Text = "balon notifikasi"
    $lblAutoKillSuffixPref.Location = New-Object System.Drawing.Point(265, 185)
    $lblAutoKillSuffixPref.AutoSize = $true
    $prefForm.Controls.Add($lblAutoKillSuffixPref)

    $chkOpenGifPref = New-Object System.Windows.Forms.CheckBox
    $chkOpenGifPref.Text = "Buka file setelah selesai rekam GIF"
    $chkOpenGifPref.Location = New-Object System.Drawing.Point(15, 214)
    $chkOpenGifPref.AutoSize = $true
    $chkOpenGifPref.Checked = ([int](Get-SavedSetting -Name "OpenGifAfterRecord" -Default 0)) -ne 0
    $prefForm.Controls.Add($chkOpenGifPref)

    # --- Pengaturan FPS GIF ---
    $lblFpsPref = New-Object System.Windows.Forms.Label
    $lblFpsPref.Text = "Kecepatan Rekam (FPS):"
    $lblFpsPref.Location = New-Object System.Drawing.Point(15, 145)
    $lblFpsPref.AutoSize = $true
    $prefForm.Controls.Add($lblFpsPref)

    $cmbFpsPref = New-Object System.Windows.Forms.ComboBox
    $cmbFpsPref.DropDownStyle = "DropDownList"
    $cmbFpsPref.Location = New-Object System.Drawing.Point(165, 142)
    $cmbFpsPref.Width = 100
    $cmbFpsPref.Items.AddRange(@("1 FPS", "2 FPS", "3 FPS"))
    
    # Muat nilai dari registry (default 2 FPS)
    $savedFpsStr = Get-SavedSetting -Name "GifFps" -Default "2 FPS"
    if ($cmbFpsPref.Items.Contains($savedFpsStr)) {
        $cmbFpsPref.SelectedItem = $savedFpsStr
    } else {
        $cmbFpsPref.SelectedIndex = 1
    }
    $prefForm.Controls.Add($cmbFpsPref)

    # --- Tombol Simpan & Batal ---
    $btnSave = New-Object System.Windows.Forms.Button
    $btnSave.Text = "Simpan"
    $btnSave.Location = New-Object System.Drawing.Point(280, 250)
    $btnSave.Size = New-Object System.Drawing.Size(80, 30)
    $btnSave.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $btnSave.Add_Click({
        Save-Setting -Name "ScreenshotPath" -Value $txtScreenshotPath.Text
        Save-Setting -Name "GifPath" -Value $txtGifPath.Text
        Save-Setting -Name "GifFps" -Value $cmbFpsPref.SelectedItem.ToString()
        Save-Setting -Name "AutoKillThreshold" -Value ([int]($cmbAutoKillPref.SelectedItem.ToString().TrimEnd('x')))
        Save-Setting -Name "OpenGifAfterRecord" -Value ([int]$chkOpenGifPref.Checked)
        $prefForm.Close()
    })
    $prefForm.Controls.Add($btnSave)

    $btnCancel = New-Object System.Windows.Forms.Button
    $btnCancel.Text = "Batal"
    $btnCancel.Location = New-Object System.Drawing.Point(370, 250)
    $btnCancel.Size = New-Object System.Drawing.Size(80, 30)
    $btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $prefForm.Controls.Add($btnCancel)

    $prefForm.AcceptButton = $btnSave
    $prefForm.CancelButton = $btnCancel

    [void]$prefForm.ShowDialog()
}
# === PATCH PREFERENSI END ===

function Set-Tab1ControlsEnabled {
    param([bool]$Enabled)
    $btnScan.Enabled = $Enabled
    $btnSelectAll.Enabled = $Enabled
    $btnUnselectAll.Enabled = $Enabled
    $btnKill.Enabled = $Enabled
    $numMin.Enabled = $Enabled
    $numMax.Enabled = $Enabled
    $chkChrome.Enabled = $Enabled
    $chkEdge.Enabled = $Enabled
    $chkFirefox.Enabled = $Enabled
}

# ------ Scan proses TAB & EKSTENSI dari Chrome, Edge, dan Firefox.
#
# Chrome & Edge sama-sama Chromium, jadi polanya identik:
#   --type=renderer                -> proses tab/konten
#   --type=renderer --extension-process -> proses ekstensi (background/service worker MV3)
#
# Firefox arsitekturnya beda (Gecko), proses anak (tab/ekstensi) ditandai
# lewat flag "-contentproc" di command line, dan jenisnya (tab biasa vs
# ekstensi) ditandai lewat kata "extension" di argumen remote-type-nya.
# CATATAN: format command-line Firefox bisa sedikit berubah antar versi,
# jadi deteksi "Ekstensi" untuk Firefox sifatnya best-effort, bukan garansi 100%.
function Scan-BrowserProcesses {
    $clb.Items.Clear()
    $script:ProcessMap.Clear()
    $script:ProcessBrowserMap.Clear()
    $clb.Items.Add("Sedang memindai proses, mohon tunggu...") | Out-Null

    $lblStatus.Text = "Loading... sedang menarik data proses browser dari sistem."
    $lblStatus.ForeColor = [System.Drawing.Color]::DodgerBlue
    Set-Tab1ControlsEnabled $false

    $form.Refresh()
    [System.Windows.Forms.Application]::DoEvents()

    $minBytes = [double]$numMin.Value * 1MB
    $maxBytes = [double]$numMax.Value * 1MB

    $targetNames = @()
    if ($chkChrome.Checked)  { $targetNames += "chrome.exe" }
    if ($chkEdge.Checked)    { $targetNames += "msedge.exe" }
    if ($chkFirefox.Checked) { $targetNames += "firefox.exe" }

    $clb.Items.Clear()

    if ($targetNames.Count -eq 0) {
        $lblStatus.Text = "Tidak ada browser yang dicentang untuk di-scan. Centang minimal satu (Chrome/Edge/Firefox)."
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkOrange
        Set-Tab1ControlsEnabled $true
        return
    }

    $filterParts = $targetNames | ForEach-Object { "Name='$_'" }
    $filter = $filterParts -join " OR "

    $rawProcs = Get-CimInstance Win32_Process -Filter $filter -ErrorAction SilentlyContinue

    $results = @()
    $outOfRange = 0

    foreach ($p in $rawProcs) {
        if ($p.ProcessId -eq $script:MyPid) { continue }
        if (-not $p.CommandLine) { continue }

        $browserLabel = $null
        $procType = $null

        switch ($p.Name) {
            'chrome.exe' {
                if ($p.CommandLine -match '--type=renderer') {
                    $browserLabel = "Chrome"
                    if ($p.CommandLine -match '--extension-process') {
                        $procType = "Ekstensi"
                    } else {
                        $procType = "Tab"
                    }
                }
            }
            'msedge.exe' {
                if ($p.CommandLine -match '--type=renderer') {
                    $browserLabel = "Edge"
                    if ($p.CommandLine -match '--extension-process') {
                        $procType = "Ekstensi"
                    } else {
                        $procType = "Tab"
                    }
                }
            }
            'firefox.exe' {
                if ($p.CommandLine -match '-contentproc') {
                    $browserLabel = "Firefox"
                    if ($p.CommandLine -match 'extension') {
                        $procType = "Ekstensi"
                    } else {
                        $procType = "Tab"
                    }
                }
            }
        }

        if (-not $browserLabel) { continue }

        $ramBytes = $null
        try { $ramBytes = (Get-Process -Id $p.ProcessId -ErrorAction Stop).WorkingSet64 } catch {}
        if (-not $ramBytes -or $ramBytes -le 0) { $ramBytes = $p.WorkingSetSize }
        if (-not $ramBytes) { $ramBytes = 0 }

        if ($ramBytes -lt $minBytes -or $ramBytes -gt $maxBytes) { $outOfRange++; continue }

        $results += [PSCustomObject]@{
            PID     = $p.ProcessId
            Browser = $browserLabel
            Type    = $procType
            RamMb   = [math]::Round($ramBytes / 1MB, 2)
        }
    }

    $results = $results | Sort-Object RamMb -Descending

    if ($results.Count -eq 0) {
        $lblStatus.Text = "Tidak ditemukan proses TAB/Ekstensi dalam rentang RAM $($numMin.Value) - $($numMax.Value) MB. $($outOfRange) proses Tab/Ekstensi terdeteksi tapi di luar rentang -- naikkan 'RAM Maks (MB)' untuk melihat proses besar."
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkOrange
        Set-Tab1ControlsEnabled $true
        return
    }

    foreach ($r in $results) {
        $browserTag = "[{0}]" -f $r.Browser.ToUpper()
        $displayText = "{0,-9} {1,-8} | PID {2,-7} | {3,8} MB" -f $browserTag, $r.Type, $r.PID, $r.RamMb
        if ($script:AutoKillExemptPids.Contains([int]$r.PID)) { $displayText += " | Bebas autokill" }
        $clb.Items.Add($displayText) | Out-Null
        $script:ProcessMap[$displayText] = $r.PID
        $script:ProcessBrowserMap[$displayText] = $r.Browser
    }

    $lblStatus.Text = "Ditemukan $($results.Count) proses (Tab/Ekstensi). Centang yang ingin dihentikan, lalu klik 'Kill Proses Terpilih'."
    if ($outOfRange -gt 0) { $lblStatus.Text += " $($outOfRange) proses di luar rentang tidak ditampilkan." }
    $lblStatus.ForeColor = [System.Drawing.Color]::DimGray

    Set-Tab1ControlsEnabled $true
}

$btnScan.Add_Click({ Scan-BrowserProcesses })

$btnSelectAll.Add_Click({
    for ($i = 0; $i -lt $clb.Items.Count; $i++) { $clb.SetItemChecked($i, $true) }
})

$btnUnselectAll.Add_Click({
    for ($i = 0; $i -lt $clb.Items.Count; $i++) { $clb.SetItemChecked($i, $false) }
})

$btnKill.Add_Click({
    $checkedItems = $clb.CheckedItems

    if ($checkedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show(
            "Belum ada proses yang dicentang.", "Peringatan",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "Yakin ingin menghentikan $($checkedItems.Count) proses browser yang dicentang?",
        "Konfirmasi",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )

    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
        $lblStatus.Text = "Dibatalkan. Tidak ada proses yang dihentikan."
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkOrange
        return
    }

    $lblStatus.Text = "Loading... sedang menghentikan proses terpilih."
    $lblStatus.ForeColor = [System.Drawing.Color]::DodgerBlue
    Set-Tab1ControlsEnabled $false
    $form.Refresh()
    [System.Windows.Forms.Application]::DoEvents()

    $killed = 0
    $failed = 0

    try {
        foreach ($item in $checkedItems) {
            $procId = $script:ProcessMap[$item]
            try {
                Stop-Process -Id $procId -Force -ErrorAction Stop
                $killed++
            } catch {
                $failed++
            }
        }
    } catch {
        $lblStatus.Text = "Terjadi error tak terduga: $($_.Exception.Message)"
        $lblStatus.ForeColor = [System.Drawing.Color]::Red
    }

    $lblStatus.Text = "Selesai: $killed proses dihentikan, $failed gagal. Daftar di-scan ulang otomatis."
    $lblStatus.ForeColor = [System.Drawing.Color]::ForestGreen

    Scan-BrowserProcesses
})

# =========================================================================
# ============ TAB 2: TOP 10 PROSES (SEMUA APLIKASI) + NOT RESPONDING ====
# =========================================================================

$lblInfoTop = New-Object System.Windows.Forms.Label
$lblInfoTop.Text = "Menampilkan proses (semua aplikasi) dengan pemakaian RAM tertinggi, termasuk yang 'Tidak Merespons'."
$lblInfoTop.Location = New-Object System.Drawing.Point(15, 18)
$lblInfoTop.AutoSize = $true
$lblInfoTop.ForeColor = [System.Drawing.Color]::DimGray
$tabPage2.Controls.Add($lblInfoTop)

$lblTopN = New-Object System.Windows.Forms.Label
$lblTopN.Text = "Jumlah proses (Top N):"
$lblTopN.Location = New-Object System.Drawing.Point(15, 50)
$lblTopN.AutoSize = $true
$tabPage2.Controls.Add($lblTopN)

$numTopN = New-Object System.Windows.Forms.NumericUpDown
$numTopN.Location = New-Object System.Drawing.Point(165, 48)
$numTopN.Width = 70
$numTopN.Minimum = 1
$numTopN.Maximum = 100
$numTopN.Value = 10
$tabPage2.Controls.Add($numTopN)

$chkOnlyHung = New-Object System.Windows.Forms.CheckBox
$chkOnlyHung.Text = "Hanya tampilkan yang Tidak Merespons"
$chkOnlyHung.Location = New-Object System.Drawing.Point(260, 50)
$chkOnlyHung.AutoSize = $true
$tabPage2.Controls.Add($chkOnlyHung)

$btnScanTop = New-Object System.Windows.Forms.Button
$btnScanTop.Text = "Scan Top Proses"
$btnScanTop.Location = New-Object System.Drawing.Point(15, 85)
$btnScanTop.Size = New-Object System.Drawing.Size(140, 32)
$tabPage2.Controls.Add($btnScanTop)

$btnSelectAllTop = New-Object System.Windows.Forms.Button
$btnSelectAllTop.Text = "Pilih Semua"
$btnSelectAllTop.Location = New-Object System.Drawing.Point(160, 85)
$btnSelectAllTop.Size = New-Object System.Drawing.Size(110, 32)
$tabPage2.Controls.Add($btnSelectAllTop)

$btnUnselectAllTop = New-Object System.Windows.Forms.Button
$btnUnselectAllTop.Text = "Batal Pilih"
$btnUnselectAllTop.Location = New-Object System.Drawing.Point(280, 85)
$btnUnselectAllTop.Size = New-Object System.Drawing.Size(110, 32)
$tabPage2.Controls.Add($btnUnselectAllTop)

# ------ CheckedListBox: Nama | PID | RAM | Status (Responding / Tidak Merespons)
$clbTop = New-Object System.Windows.Forms.CheckedListBox
$clbTop.Location = New-Object System.Drawing.Point(15, 125)
$clbTop.Size = New-Object System.Drawing.Size(535, 295)
$clbTop.CheckOnClick = $true
$clbTop.Font = New-Object System.Drawing.Font("Consolas", 9)
$tabPage2.Controls.Add($clbTop)

$btnKillTop = New-Object System.Windows.Forms.Button
$btnKillTop.Text = "Kill Proses Terpilih"
$btnKillTop.Location = New-Object System.Drawing.Point(15, 428)
$btnKillTop.Size = New-Object System.Drawing.Size(180, 36)
$btnKillTop.BackColor = [System.Drawing.Color]::IndianRed
$btnKillTop.ForeColor = [System.Drawing.Color]::White
$tabPage2.Controls.Add($btnKillTop)

# ------ "Buka Proses" di sini SENGAJA tidak dibatasi tab/ekstensi browser saja
# ------ (beda dengan Tab 1 & Tab 3), karena tab ini memang untuk proses
# ------ APAPUN (bukan cuma browser) -- kalau prosesnya bukan browser sama
# ------ sekali, fungsi ini tetap coba buka window proses itu apa adanya.
$btnOpenProcess2 = New-Object System.Windows.Forms.Button
$btnOpenProcess2.Text = "Buka Proses Terpilih"
$btnOpenProcess2.Location = New-Object System.Drawing.Point(205, 428)
$btnOpenProcess2.Size = New-Object System.Drawing.Size(180, 36)
$tabPage2.Controls.Add($btnOpenProcess2)

$lblStatusTop = New-Object System.Windows.Forms.Label
$lblStatusTop.Text = "Siap. Klik 'Scan Top Proses' untuk memindai."
$lblStatusTop.Location = New-Object System.Drawing.Point(15, 472)
$lblStatusTop.Size = New-Object System.Drawing.Size(535, 55)
$lblStatusTop.ForeColor = [System.Drawing.Color]::DimGray
$tabPage2.Controls.Add($lblStatusTop)

$btnOpenProcess2.Add_Click({
    if (-not $clbTop.SelectedItem) {
        [System.Windows.Forms.MessageBox]::Show("Klik salah satu baris di daftar dulu (untuk menyorotnya), baru klik 'Buka Proses Terpilih'.", "Belum Ada yang Disorot",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        return
    }
    $procId = $script:TopProcessMap[$clbTop.SelectedItem.ToString()]
    if (-not $procId) { return }
    $procName = ""
    try { $procName = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch {}
    Open-ProcessWindow -ProcessId $procId -ProcessName $procName -RequireTabOrExtension $false
})

function Set-Tab2ControlsEnabled {
    param([bool]$Enabled)
    $btnScanTop.Enabled = $Enabled
    $btnSelectAllTop.Enabled = $Enabled
    $btnUnselectAllTop.Enabled = $Enabled
    $btnKillTop.Enabled = $Enabled
    $numTopN.Enabled = $Enabled
    $chkOnlyHung.Enabled = $Enabled
}

# ------ Fungsi: scan top-N proses APAPUN (bukan cuma chrome) berdasar RAM (WorkingSet),
# ------ termasuk deteksi status "Tidak Merespons" via properti .Responding milik
# ------ System.Diagnostics.Process. Properti ini hanya berarti untuk proses yang
# ------ punya jendela GUI (MainWindowHandle terisi); proses tanpa jendela (service,
# ------ background process) selalu dianggap "Responding" oleh Windows apa adanya,
# ------ jadi statusnya ditandai "N/A (tanpa jendela)" supaya tidak menyesatkan.
function Scan-TopProcesses {
    try {
        # 1. Siapkan UI
        $clbTop.Items.Clear()
        $script:TopProcessMap.Clear()
        $clbTop.Items.Add("Sedang memindai seluruh proses, mohon tunggu...") | Out-Null
        $lblStatusTop.Text = "Loading... sedang menarik data seluruh proses."
        $lblStatusTop.ForeColor = [System.Drawing.Color]::DodgerBlue
        Set-Tab2ControlsEnabled $false
        
        # Paksa UI menggambar teks "Loading"
        $form.Refresh()
        [System.Windows.Forms.Application]::DoEvents()

        # 2. Baca nilai kontrol
        $topN = [int]$numTopN.Value
        $onlyHung = [bool]$chkOnlyHung.Checked

        # 3. Ambil proses (Native .NET)
        $allProcs = @([System.Diagnostics.Process]::GetProcesses() | Where-Object { $_.Id -ne 0 -and $_.Id -ne $script:MyPid })

        $ranked = @()
        foreach ($proc in $allProcs) {
            $ram = [int64]0
            try { $ram = [int64]$proc.WorkingSet64 } catch { $ram = [int64]0 }
            $ranked += [PSCustomObject]@{ Proc = $proc; Ram = $ram }
        }
        $ranked = $ranked | Sort-Object Ram -Descending

        if ($onlyHung) {
            $ranked = @($ranked | Where-Object {
                try { $_.Proc.MainWindowHandle -ne 0 -and -not $_.Proc.Responding } catch { $false }
            })
        }

        if ($topN -le 0) { $topN = 10 }
        $top = $ranked | Select-Object -First $topN

        # 4. Tampilkan Hasil
        $clbTop.Items.Clear()
        
        if (-not $top -or $top.Count -eq 0) {
            if ($onlyHung) {
                $lblStatusTop.Text = "Tidak ada proses yang berstatus 'Tidak Merespons' saat ini."
            } else {
                $lblStatusTop.Text = "Tidak ada data proses yang bisa dibaca."
            }
            $lblStatusTop.ForeColor = [System.Drawing.Color]::DarkOrange
            return
        }

        $hungCount = 0
        $clbTop.BeginUpdate()
        try {
            foreach ($item in $top) {
                $p = $item.Proc
                $ramMb = [math]::Round($item.Ram / 1MB, 2)
                $status = "N/A"

                try {
                    if ($p.MainWindowHandle -ne 0) {
                        if ($p.Responding) {
                            $status = "Normal"
                        } else {
                            $status = "TIDAK MERESPONS"
                            $hungCount++
                        }
                    } else {
                        $status = "N/A (tanpa jendela)"
                    }
                } catch {
                    $status = "Error"
                }

                try { $procName = $p.ProcessName } catch { $procName = "?" }
                if ($procName.Length -gt 22) { $procName = $procName.Substring(0, 22) }

                $displayText = "{0,-22} | PID {1,-7} | {2,8} MB | {3}" -f $procName, $p.Id, $ramMb, $status
                $clbTop.Items.Add($displayText) | Out-Null
                $script:TopProcessMap[$displayText] = $p.Id
            }
        } finally {
            $clbTop.EndUpdate()
        }

        $lblStatusTop.Text = "Ditemukan $($top.Count) proses (dari total $($allProcs.Count) proses berjalan). $hungCount di antaranya Tidak Merespons."
        $lblStatusTop.ForeColor = [System.Drawing.Color]::DimGray

    } catch {
        $lblStatusTop.Text = "Error Scan: $($_.Exception.Message)"
        $lblStatusTop.ForeColor = [System.Drawing.Color]::Red
    } finally {
        Set-Tab2ControlsEnabled $true
    }
}

$btnScanTop.Add_Click({ Scan-TopProcesses })

$btnUnselectAllTop.Add_Click({
    for ($i = 0; $i -lt $clbTop.Items.Count; $i++) { $clbTop.SetItemChecked($i, $false) }
})

$btnKillTop.Add_Click({
    $checkedItems = $clbTop.CheckedItems

    if ($checkedItems.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show(
            "Belum ada proses yang dicentang.", "Peringatan",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    $confirm = [System.Windows.Forms.MessageBox]::Show(
        "PERHATIAN: ini menutup PAKSA $($checkedItems.Count) proses APAPUN yang dicentang (bukan cuma Chrome), termasuk kemungkinan aplikasi penting yang sedang tidak merespons sementara. Pastikan sudah benar sebelum lanjut.`n`nYakin ingin menghentikan proses yang dicentang?",
        "Konfirmasi Kill Proses",
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    )

    if ($confirm -ne [System.Windows.Forms.DialogResult]::Yes) {
        $lblStatusTop.Text = "Dibatalkan. Tidak ada proses yang dihentikan."
        $lblStatusTop.ForeColor = [System.Drawing.Color]::DarkOrange
        return
    }

    $lblStatusTop.Text = "Loading... sedang menghentikan proses terpilih."
    $lblStatusTop.ForeColor = [System.Drawing.Color]::DodgerBlue
    Set-Tab2ControlsEnabled $false
    $form.Refresh()
    [System.Windows.Forms.Application]::DoEvents()

    $killed = 0
    $failed = 0

    foreach ($item in $checkedItems) {
        $procId = $script:TopProcessMap[$item]
        try {
            Stop-Process -Id $procId -Force -ErrorAction Stop
            $killed++
        } catch {
            $failed++
        }
    }

    $lblStatusTop.Text = "Selesai: $killed proses dihentikan, $failed gagal. Daftar di-scan ulang otomatis."
    $lblStatusTop.ForeColor = [System.Drawing.Color]::ForestGreen

    Scan-TopProcesses
})

# =========================================================================
# ================ TAB 3: MONITOR SISTEM (deteksi PC terasa berat) =======
# =========================================================================
#
# Tidak ada API resmi untuk "gerakan kursor mouse", jadi deteksi "PC berat"
# didekati lewat 3 sinyal terukur:
#   1) CPU total sistem tinggi terus-menerus (bukan spike sesaat)
#   2) RAM bebas tinggal sedikit
#   3) Message loop GUI ini sendiri molor (timer yang harusnya tick tiap
#      beberapa detik tapi telat jauh) -> proksi langsung buat "UI kerasa
#      nge-lag" (termasuk kursor), karena kalau ini juga lag, kemungkinan
#      besar seluruh sistem sedang antre CPU.
# Kalau salah satu/lebih bertahan beberapa sample berturut-turut -> alert.

$lblThreshCpu = New-Object System.Windows.Forms.Label
$lblThreshCpu.Text = "Ambang CPU Total (%):"
$lblThreshCpu.Location = New-Object System.Drawing.Point(15, 20)
$lblThreshCpu.AutoSize = $true
$tabPage3.Controls.Add($lblThreshCpu)

$numThreshCpu = New-Object System.Windows.Forms.NumericUpDown
$numThreshCpu.Location = New-Object System.Drawing.Point(165, 18)
$numThreshCpu.Width = 70
$numThreshCpu.Minimum = 10
$numThreshCpu.Maximum = 100
$numThreshCpu.Value = 50
$tabPage3.Controls.Add($numThreshCpu)

$lblThreshMem = New-Object System.Windows.Forms.Label
$lblThreshMem.Text = "Ambang RAM Bebas Minimal (%):"
$lblThreshMem.Location = New-Object System.Drawing.Point(255, 20)
$lblThreshMem.AutoSize = $true
$tabPage3.Controls.Add($lblThreshMem)

$numThreshMem = New-Object System.Windows.Forms.NumericUpDown
$numThreshMem.Location = New-Object System.Drawing.Point(460, 18)
$numThreshMem.Width = 70
$numThreshMem.Minimum = 1
$numThreshMem.Maximum = 50
$numThreshMem.Value = 20
$tabPage3.Controls.Add($numThreshMem)

$lblThreshDrift = New-Object System.Windows.Forms.Label
$lblThreshDrift.Text = "Ambang Lag UI (ms):"
$lblThreshDrift.Location = New-Object System.Drawing.Point(15, 52)
$lblThreshDrift.AutoSize = $true
$tabPage3.Controls.Add($lblThreshDrift)

$numThreshDrift = New-Object System.Windows.Forms.NumericUpDown
$numThreshDrift.Location = New-Object System.Drawing.Point(165, 50)
$numThreshDrift.Width = 70
$numThreshDrift.Minimum = 300
$numThreshDrift.Maximum = 10000
$numThreshDrift.Increment = 100
$numThreshDrift.Value = 500
$tabPage3.Controls.Add($numThreshDrift)

$lblThreshConsec = New-Object System.Windows.Forms.Label
$lblThreshConsec.Text = "Sample Beruntun Sebelum Alert:"
$lblThreshConsec.Location = New-Object System.Drawing.Point(255, 52)
$lblThreshConsec.AutoSize = $true
$tabPage3.Controls.Add($lblThreshConsec)

$numThreshConsec = New-Object System.Windows.Forms.NumericUpDown
$numThreshConsec.Location = New-Object System.Drawing.Point(460, 50)
$numThreshConsec.Width = 70
$numThreshConsec.Minimum = 1
$numThreshConsec.Maximum = 10
$numThreshConsec.Value = 2
$tabPage3.Controls.Add($numThreshConsec)

$chkMonitorActive = New-Object System.Windows.Forms.CheckBox
$chkMonitorActive.Text = "Aktifkan Monitoring Otomatis"
$chkMonitorActive.Location = New-Object System.Drawing.Point(15, 85)
$chkMonitorActive.AutoSize = $true
$chkMonitorActive.Checked = $true
$tabPage3.Controls.Add($chkMonitorActive)

# ------ Autokill: kalau dinyalakan, proses tersangka di-kill OTOMATIS tanpa
# ------ konfirmasi manual setelah balon notifikasi muncul 3x untuk proses yang
# ------ SAMA secara berturut-turut. Demi keamanan, ini DIBATASI hanya untuk
# ------ proses tab/ekstensi browser (chrome.exe, msedge.exe, firefox.exe) --
# ------ proses lain (aplikasi/sistem) TIDAK akan pernah di-autokill meskipun
# ------ checkbox ini aktif, supaya tidak ada risiko mematikan proses penting
# ------ secara otomatis tanpa sepengetahuan user.
$chkAutoKillSuspect = New-Object System.Windows.Forms.CheckBox
$chkAutoKillSuspect.Text = "Aktifkan Autokill Tersangka Tab Browser"
$chkAutoKillSuspect.Location = New-Object System.Drawing.Point(15, 108)
$chkAutoKillSuspect.AutoSize = $true
$chkAutoKillSuspect.Checked = $false
$chkAutoKillSuspect.ForeColor = [System.Drawing.Color]::DarkRed
$tabPage3.Controls.Add($chkAutoKillSuspect)

# ------ Select ambang jumlah balon notifikasi sebelum Autokill dieksekusi
# ------ (dulu hardcode 3x, sekarang bisa dipilih: 3x / 5x / 10x)


# ------ Fungsi kecil: ambil angka ambang dari combo ("5x" -> 5)

# ------ METER DINAMIS: CPU Total, RAM Terpakai, Lag UI. Digambar custom pakai
# ------ Panel (bar luar + bar isi), supaya warnanya bisa berubah sesuai
# ------ ambang batas (hijau/oranye/merah) tanpa terpengaruh tema Windows
# ------ seperti kalau pakai ProgressBar bawaan.
$script:MeterOuterWidth = 330

function New-MeterRow {
    param([string]$LabelText, [int]$Y)

    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $LabelText
    $lbl.Location = New-Object System.Drawing.Point(15, $Y)
    $lbl.Size = New-Object System.Drawing.Size(95, 18)
    $lbl.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    $tabPage3.Controls.Add($lbl)

    $outer = New-Object System.Windows.Forms.Panel
    $outer.Location = New-Object System.Drawing.Point(115, $Y)
    $outer.Size = New-Object System.Drawing.Size($script:MeterOuterWidth, 16)
    $outer.BackColor = [System.Drawing.Color]::Gainsboro
    $outer.BorderStyle = "FixedSingle"
    $tabPage3.Controls.Add($outer)

    $fill = New-Object System.Windows.Forms.Panel
    $fill.Location = New-Object System.Drawing.Point(0, 0)
    $fill.Size = New-Object System.Drawing.Size(0, 14)
    $fill.BackColor = [System.Drawing.Color]::MediumSeaGreen
    $outer.Controls.Add($fill)

    $valLbl = New-Object System.Windows.Forms.Label
    $valLbl.Text = "--"
    $valLbl.Location = New-Object System.Drawing.Point(452, $Y)
    $valLbl.Size = New-Object System.Drawing.Size(95, 18)
    $valLbl.Font = New-Object System.Drawing.Font("Consolas", 8.5)
    $tabPage3.Controls.Add($valLbl)

    return [PSCustomObject]@{ Outer = $outer; Fill = $fill; ValueLabel = $valLbl }
}

$script:MeterCpu = New-MeterRow -LabelText "CPU Total:"    -Y 133
$script:MeterRam = New-MeterRow -LabelText "RAM Terpakai:" -Y 160
$script:MeterLag = New-MeterRow -LabelText "Lag UI:"       -Y 187

# ------ Update isian & warna satu meter. PercentValue 0-100 menentukan lebar
# ------ bar; IsBreached/IsWarning menentukan warnanya (merah/oranye/hijau).
function Set-MeterFill {
    param($Meter, [double]$PercentValue, [string]$ValueText, [bool]$IsBreached, [bool]$IsWarning)

    $clamped = [Math]::Max(0, [Math]::Min(100, $PercentValue))
    $Meter.Fill.Width = [int]($script:MeterOuterWidth * ($clamped / 100))

    if ($IsBreached) {
        $Meter.Fill.BackColor = [System.Drawing.Color]::IndianRed
        $Meter.ValueLabel.ForeColor = [System.Drawing.Color]::DarkRed
    } elseif ($IsWarning) {
        $Meter.Fill.BackColor = [System.Drawing.Color]::Orange
        $Meter.ValueLabel.ForeColor = [System.Drawing.Color]::DarkOrange
    } else {
        $Meter.Fill.BackColor = [System.Drawing.Color]::MediumSeaGreen
        $Meter.ValueLabel.ForeColor = [System.Drawing.Color]::DarkGreen
    }

    $Meter.ValueLabel.Text = $ValueText
}

$lblLogHeader = New-Object System.Windows.Forms.Label
$lblLogHeader.Text = "Riwayat Peringatan:"
$lblLogHeader.Location = New-Object System.Drawing.Point(15, 220)
$lblLogHeader.AutoSize = $true
$tabPage3.Controls.Add($lblLogHeader)

$lstAlertLog = New-Object System.Windows.Forms.ListBox
$lstAlertLog.Location = New-Object System.Drawing.Point(15, 245)
$lstAlertLog.Size = New-Object System.Drawing.Size(535, 125)
$lstAlertLog.Font = New-Object System.Drawing.Font("Consolas", 8.5)
$tabPage3.Controls.Add($lstAlertLog)

# ------ Render custom per-baris: tiap entri log ditulis dengan prefix
# ------ "[HH:mm:ss] [TAG] pesan..." -- TAG itu yang menentukan warnanya di sini,
# ------ supaya jenis alert (CPU/RAM/Lag/Disk/Autokill/Korelasi/dst) gampang
# ------ dipindai mata tanpa harus baca teksnya satu-satu.
$script:AlertTagColors = @{
    'CPU'       = [System.Drawing.Color]::FromArgb(190, 30, 30)
    'RAM'       = [System.Drawing.Color]::FromArgb(139, 18, 174)
    'LAG'       = [System.Drawing.Color]::FromArgb(0, 90, 190)
    'DISK'      = [System.Drawing.Color]::FromArgb(160, 100, 0)
    'DISKSIBUK' = [System.Drawing.Color]::FromArgb(205, 95, 0)
    'KORELASI'  = [System.Drawing.Color]::FromArgb(170, 0, 130)
    'AUTOKILL'  = [System.Drawing.Color]::FromArgb(190, 0, 0)
    'KILL'      = [System.Drawing.Color]::FromArgb(150, 0, 0)
    'KECUALI'   = [System.Drawing.Color]::DimGray
    'TRIPLESPIKE' = [System.Drawing.Color]::FromArgb(210, 0, 0)
}
$script:AlertTagHighlightBg = @{
    'KORELASI' = [System.Drawing.Color]::FromArgb(250, 230, 250)
    'AUTOKILL' = [System.Drawing.Color]::FromArgb(255, 225, 225)
    'TRIPLESPIKE' = [System.Drawing.Color]::FromArgb(255, 210, 210)
}

$lstAlertLog.DrawMode = "OwnerDrawFixed"
$lstAlertLog.Add_DrawItem({
    param($eventSender, $e)
    if ($e.Index -lt 0) { return }

    $text = $lstAlertLog.Items[$e.Index].ToString()
    $tag = $null
    if ($text -match '^\[\d{2}:\d{2}:\d{2}\]\s*\[([A-Z]+)\]') { $tag = $Matches[1] }

    $isSelected = [bool]($e.State -band [System.Windows.Forms.DrawItemState]::Selected)

    if ($isSelected) {
        $e.DrawBackground()
        $textColor = [System.Drawing.Color]::White
    } else {
        $bg = [System.Drawing.Color]::White
        if ($tag -and $script:AlertTagHighlightBg.ContainsKey($tag)) { $bg = $script:AlertTagHighlightBg[$tag] }
        $bgBrush = New-Object System.Drawing.SolidBrush($bg)
        $e.Graphics.FillRectangle($bgBrush, $e.Bounds)
        $bgBrush.Dispose()
        $textColor = [System.Drawing.Color]::Black
        if ($tag -and $script:AlertTagColors.ContainsKey($tag)) { $textColor = $script:AlertTagColors[$tag] }
    }

    $brush = New-Object System.Drawing.SolidBrush($textColor)
    $e.Graphics.DrawString($text, $e.Font, $brush, $e.Bounds.X + 2, $e.Bounds.Y + 1)
    $brush.Dispose()
    $e.DrawFocusRectangle()
})

function Show-AlertHistoryDetail {
    param([string]$Line)
    if ([string]::IsNullOrWhiteSpace($Line)) { return }

    $waktu = ""
    $kategori = ""
    $pesan = $Line
    if ($Line -match '^\[(\d{2}:\d{2}:\d{2})\]\s*\[([^\]]+)\]\s*(.*)$') {
        $waktu = $Matches[1]
        $kategori = $Matches[2]
        $pesan = $Matches[3]
    }

    $statusNow = ""
    if ($pesan -match '\(PID (\d+)\)') {
        $procId = [int]$Matches[1]
        $proc = $null
        try { $proc = Get-Process -Id $procId -ErrorAction Stop } catch {}
        if ($proc) {
            $ramNow = [math]::Round($proc.WorkingSet64 / 1MB, 1)
            $cpuNow = 0.0
            try { $cpuNow = [math]::Round($proc.CPU, 1) } catch { $cpuNow = 0.0 }
            $statusNow = "Status proses saat ini: MASIH BERJALAN -- $($proc.ProcessName) (PID $procId), RAM sekarang: $ramNow MB, total CPU time: $cpuNow detik."
        } else {
            $statusNow = "Status proses saat ini: SUDAH TIDAK BERJALAN (PID $procId sudah berakhir)."
        }
    }

    $detailForm = New-Object System.Windows.Forms.Form
    $detailForm.Text = "Detail Riwayat Peringatan"
    $detailForm.Size = New-Object System.Drawing.Size(520, 260)
    $detailForm.StartPosition = "CenterParent"
    $detailForm.FormBorderStyle = "FixedDialog"
    $detailForm.MaximizeBox = $false
    try { $detailForm.Icon = $script:AppIcon } catch {}

    $txt = New-Object System.Windows.Forms.TextBox
    $txt.Multiline = $true
    $txt.ReadOnly = $true
    $txt.ScrollBars = "Vertical"
    $txt.Dock = "Fill"
    $txt.Font = New-Object System.Drawing.Font("Consolas", 9.5)
    $txt.Text = "Waktu    : $waktu`r`nKategori : $kategori`r`n`r`nPesan lengkap:`r`n$pesan`r`n`r`n$statusNow"
    $detailForm.Controls.Add($txt)

    [void]$detailForm.ShowDialog($form)
    $detailForm.Dispose()
}

$lstAlertLog.Add_MouseClick({
    param($sender, $e)
    if ($e.Button -ne [System.Windows.Forms.MouseButtons]::Left) { return }
    $idx = $lstAlertLog.IndexFromPoint($e.Location)
    if ($idx -ge 0 -and $idx -lt $lstAlertLog.Items.Count) {
        try { Show-AlertHistoryDetail -Line $lstAlertLog.Items[$idx].ToString() } catch {}
    }
})

$btnKillSuspect = New-Object System.Windows.Forms.Button
$btnKillSuspect.Text = "Kill Sekarang"
$btnKillSuspect.Location = New-Object System.Drawing.Point(15, 378)
$btnKillSuspect.Size = New-Object System.Drawing.Size(110, 32)
$btnKillSuspect.BackColor = [System.Drawing.Color]::IndianRed
$btnKillSuspect.ForeColor = [System.Drawing.Color]::White
$btnKillSuspect.Enabled = $false
$tabPage3.Controls.Add($btnKillSuspect)

# ------ Tombol untuk membawa WINDOW browser yang menaungi proses tersangka
# ------ ke depan layar. Teks tombol otomatis menampilkan PID tersangka saat ini.
$btnOpenSuspect = New-Object System.Windows.Forms.Button
$btnOpenSuspect.Text = "Buka Proses Tersangka"
$btnOpenSuspect.Location = New-Object System.Drawing.Point(133, 378)
$btnOpenSuspect.Size = New-Object System.Drawing.Size(260, 32)
$btnOpenSuspect.Enabled = $false
$tabPage3.Controls.Add($btnOpenSuspect)

$btnClearLog = New-Object System.Windows.Forms.Button
$btnClearLog.Text = "Bersihkan Log"
$btnClearLog.Location = New-Object System.Drawing.Point(401, 378)
$btnClearLog.Size = New-Object System.Drawing.Size(134, 32)
$tabPage3.Controls.Add($btnClearLog)

$btnExcludeSuspect = New-Object System.Windows.Forms.Button
$btnExcludeSuspect.Text = "Kecualikan Proses Ini"
$btnExcludeSuspect.Location = New-Object System.Drawing.Point(15, 414)
$btnExcludeSuspect.Size = New-Object System.Drawing.Size(300, 32)
$btnExcludeSuspect.Enabled = $false
$tabPage3.Controls.Add($btnExcludeSuspect)

$lblSuspect = New-Object System.Windows.Forms.Label
$lblSuspect.Text = "Belum ada proses tersangka."
$lblSuspect.Location = New-Object System.Drawing.Point(15, 452)
$lblSuspect.Size = New-Object System.Drawing.Size(535, 50)
$lblSuspect.ForeColor = [System.Drawing.Color]::DimGray
$tabPage3.Controls.Add($lblSuspect)

# ------ Fungsi: bawa WINDOW browser yang menaungi proses tersangka ke depan.
# ------ KETERBATASAN JUJUR: tidak ada API resmi untuk fokus ke TAB spesifik
# ------ dari luar browser. Ini cuma membuka/mem-foreground-kan WINDOW-nya
# ------ (lewat proses induk kalau proses tersangka sendiri tidak punya jendela),
# ------ tab yang tampil tergantung state terakhir window itu di browser.
# ------ Bangunkan layar (kalau lagi mati/tergelapkan karena hemat daya/screensaver)
# ------ setiap kali ada notifikasi penting -- supaya balon notifikasi beneran
# ------ kelihatan, bukan cuma nongol lalu tidak pernah dilihat karena layar mati.
# ------ CATATAN: ini TIDAK bisa membangunkan PC dari mode Sleep/Hibernate
# ------ sungguhan (proses ini sendiri berhenti jalan kalau PC sleep) -- ini
# ------ cuma berlaku saat PC menyala tapi LAYAR-nya mati/meredup karena
# ------ pengaturan hemat daya monitor atau screensaver.
function Invoke-WakeScreen {
    try {
        # ------ WM_SYSCOMMAND + SC_MONITORPOWER, lParam -1 = nyalakan monitor
        [Win32Api]::PostMessage([IntPtr]0xffff, 0x0112, [IntPtr]0xF170, [IntPtr](-1)) | Out-Null
        # ------ Gerakkan "mouse" secara virtual (tanpa memindah kursor sungguhan
        # ------ secara mengganggu) buat reset idle-timer screensaver/hemat daya
        [Win32Api]::mouse_event(0x0001, 0, 0, 0, [UIntPtr]::Zero)
        # ------ ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED --
        # ------ cegah layar/system langsung tidur lagi sesaat setelah dinyalakan
        [Win32Api]::SetThreadExecutionState(0x80000003) | Out-Null
    } catch {}
}

function Test-ProcessIdentity {
    param([int]$ProcessId, [string]$ProcessName)
    if ($ProcessId -le 0) { return $false }
    try {
        $p = Get-Process -Id $ProcessId -ErrorAction Stop
        return ($p.ProcessName -eq $ProcessName)
    } catch { return $false }
}

function Test-IsOpenableBrowserProcess {
    param([int]$ProcessId, [string]$ProcessName)
    if ($script:BrowserExeNames -notcontains $ProcessName) { return $false }
    try { $wmiProc = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction Stop } catch { return $false }
    if (-not $wmiProc -or -not $wmiProc.CommandLine) { return $false }
    $cmd = $wmiProc.CommandLine
    if ($ProcessName -eq 'firefox') { return [bool]($cmd -match '-contentproc') }
    return [bool](($cmd -match '--type=renderer') -or ($cmd -match '--extension-process'))
}

function Reset-SuspectPanel {
    $script:SuspectPid = $null
    $script:SuspectName = $null
    $script:SuspectIsBrowserTab = $false
    $btnOpenSuspect.Enabled = $false
    $btnOpenSuspect.Text = "Buka Proses Tersangka"
    $btnKillSuspect.Enabled = $false
    $btnExcludeSuspect.Enabled = $false
    $btnExcludeSuspect.Text = "Kecualikan Proses Ini"
    $lblSuspect.Text = "Belum ada proses tersangka."
    $lblSuspect.ForeColor = [System.Drawing.Color]::DimGray
}

function Show-TabPicker {
    param([System.Collections.Generic.List[IntPtr]]$Hwnds, [string]$ProcessName, [int]$SuspectPid)

    try {
        if (-not ("System.Windows.Automation.AutomationElement" -as [type])) {
            Add-Type -AssemblyName UIAutomationClient
            Add-Type -AssemblyName UIAutomationTypes
        }
    } catch { return $false }

    # ------ Baca daftar tab (UI Automation) dari tiap window browser yang
    # ------ barusan dimunculkan. Renderer PID tidak punya window sendiri dan
    # ------ tidak ada API resmi pemetaan PID->tab, jadi ini membantu user
    # ------ lompat manual dengan cepat: klik judul tab -> tab langsung aktif.
    $form.UseWaitCursor = $true
    [System.Windows.Forms.Application]::DoEvents()

    $script:TabPickerTargets = @()
    foreach ($hw in $Hwnds) {
        try {
            $winEl = [System.Windows.Automation.AutomationElement]::FromHandle($hw)
            $winTitle = $winEl.Current.Name
            if ([string]::IsNullOrWhiteSpace($winTitle)) { $winTitle = "(window tanpa judul)" }
            $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::TabItem)
            foreach ($t in $winEl.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)) {
                try {
                    $tabName = $t.Current.Name
                    if ([string]::IsNullOrWhiteSpace($tabName)) { $tabName = "(tanpa judul)" }
                    $script:TabPickerTargets += [PSCustomObject]@{ Hw = $hw; WindowTitle = $winTitle; Tab = $tabName; Element = $t }
                } catch {}
            }
        } catch {}
    }

    $form.UseWaitCursor = $false
    if ($script:TabPickerTargets.Count -eq 0) { return $false }

    $picker = New-Object System.Windows.Forms.Form
    $picker.Text = "Pilih Tab $ProcessName -- Tersangka PID $SuspectPid"
    $picker.Size = New-Object System.Drawing.Size(600, 440)
    $picker.StartPosition = "CenterParent"
    $picker.TopMost = $true

    $lblHint = New-Object System.Windows.Forms.Label
    $lblHint.Text = "Klik ganda baris di bawah untuk langsung lompat ke tab itu. Tab tersangka (PID $SuspectPid) ada di salah satunya."
    $lblHint.Location = New-Object System.Drawing.Point(12, 10)
    $lblHint.Size = New-Object System.Drawing.Size(560, 20)

    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = "Details"
    $lv.FullRowSelect = $true
    $lv.MultiSelect = $false
    $lv.HideSelection = $false
    $lv.Location = New-Object System.Drawing.Point(12, 35)
    $lv.Size = New-Object System.Drawing.Size(560, 320)
    [void]$lv.Columns.Add("Judul Tab", 380)
    [void]$lv.Columns.Add("Window", 160)

    foreach ($target in $script:TabPickerTargets) {
        $li = New-Object System.Windows.Forms.ListViewItem($target.Tab)
        [void]$li.SubItems.Add($target.WindowTitle)
        [void]$lv.Items.Add($li)
    }

    $btnFocus = New-Object System.Windows.Forms.Button
    $btnFocus.Text = "Fokuskan Tab Terpilih"
    $btnFocus.Location = New-Object System.Drawing.Point(12, 365)
    $btnFocus.Size = New-Object System.Drawing.Size(180, 30)

    $btnClose = New-Object System.Windows.Forms.Button
    $btnClose.Text = "Tutup"
    $btnClose.Location = New-Object System.Drawing.Point(480, 365)
    $btnClose.Size = New-Object System.Drawing.Size(92, 30)

    $picker.Controls.AddRange(@($lblHint, $lv, $btnFocus, $btnClose))

    $focusTab = {
        if ($lv.SelectedItems.Count -eq 0) { return }
        $idx = $lv.SelectedItems[0].Index
        if ($idx -ge $script:TabPickerTargets.Count) { return }
        $target = $script:TabPickerTargets[$idx]
        try {
            [Win32Api]::ShowWindowAsync($target.Hw, 9) | Out-Null
            [Win32Api]::SetForegroundWindow($target.Hw) | Out-Null
            try {
                $selPat = $target.Element.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
                $selPat.Select()
            } catch {}
        } catch {}
        $picker.Close()
    }

    $lv.Add_DoubleClick($focusTab)
    $btnFocus.Add_Click($focusTab)
    $btnClose.Add_Click({ $picker.Close() })

    [void]$picker.ShowDialog($form)
    $picker.Dispose()
    return $true
}

function Open-ProcessWindow {
    param([int]$ProcessId, [string]$ProcessName, [bool]$RequireTabOrExtension = $false)

    # ------ Verifikasi identitas proses dulu: PID bisa sudah dipakai ulang
    # ------ oleh proses lain sejak data tersangka ditampilkan. Tanpa cek ini,
    # ------ aksi 'Buka Proses' bisa mengarah ke proses yang salah.
    if (-not (Test-ProcessIdentity -ProcessId $ProcessId -ProcessName $ProcessName)) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Proses '$ProcessName' (PID $ProcessId) sudah tidak berjalan, atau PID-nya sudah dipakai proses lain. Data yang tampil sudah basi -- silakan scan ulang atau tunggu deteksi tersangka berikutnya.",
            "PID Tidak Valid",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    if ($RequireTabOrExtension -and -not (Test-IsOpenableBrowserProcess -ProcessId $ProcessId -ProcessName $ProcessName)) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "'Buka Proses' cuma berlaku untuk proses TAB atau EKSTENSI browser (chrome/edge/firefox). Proses '$ProcessName' (PID $ProcessId) kemungkinan window UTAMA browser, proses GPU, atau utility -- tidak relevan untuk dibuka lewat fitur ini.",
            "Tidak Berlaku untuk Proses Ini",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    # ------ 1) Coba window milik proses ITU SENDIRI dulu (jarang, tapi bisa
    # ------ kejadian untuk PWA/app-mode atau devtools yang dipisah jadi window).
    $windows = [Win32Api]::GetTopLevelWindowsForProcess($ProcessId)

    # ------ 2) Kalau tidak ada, coba proses INDUK -- tapi DIVERIFIKASI dulu
    # ------ nama prosesnya harus SAMA dengan target (mis. renderer chrome
    # ------ -> induknya juga harus chrome.exe). ParentProcessId dari WMI bisa
    # ------ BASI (proses induk aslinya sudah tutup, PID-nya dipakai ulang
    # ------ proses lain yang sama sekali tidak nyambung) -- makanya tidak
    # ------ langsung dipercaya begitu saja seperti versi sebelumnya.
    if ($windows.Count -eq 0) {
        try {
            $procInfo = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction Stop
            $parentCandidate = Get-Process -Id $procInfo.ParentProcessId -ErrorAction Stop
            if ($parentCandidate.ProcessName -eq $ProcessName) {
                $windows = [Win32Api]::GetTopLevelWindowsForProcess($parentCandidate.Id)
            }
        } catch {}
    }

    # ------ 3) Kalau masih kosong (induk tidak valid/basi/tanpa window), cari
    # ------ SEMUA proses browser UTAMA (nama sama, TANPA flag --type=) yang
    # ------ sedang berjalan di seluruh sistem, pakai kandidat pertama yang
    # ------ punya window -- fallback ini menutup celah PID induk yang basi.
    if ($windows.Count -eq 0) {
        $mainCandidates = Get-CimInstance Win32_Process -Filter "Name='$ProcessName.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and ($_.CommandLine -notmatch '--type=') }
        foreach ($cand in $mainCandidates) {
            $w = [Win32Api]::GetTopLevelWindowsForProcess([int]$cand.ProcessId)
            if ($w.Count -gt 0) { $windows = $w; break }
        }
    }

    if ($windows.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            "Tidak menemukan window untuk proses '$ProcessName' (PID $ProcessId). Mungkin prosesnya sudah tertutup, atau semua window terkait sedang tersembunyi/tanpa judul.`n`nCatatan: fitur ini membuka WINDOW browser yang menaungi tab/ekstensi tersebut, BUKAN langsung fokus ke tab spesifiknya -- tidak ada API resmi untuk itu dari luar browser.",
            "Window Tidak Ditemukan",
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return
    }

    # ------ Restore SEMUA window yang ditemukan (bukan cuma satu tebakan),
    # ------ lalu foreground-kan yang pertama. Kalau lebih dari satu window
    # ------ (user punya beberapa window browser terbuka), semuanya tetap
    # ------ dimunculkan ke layar supaya user bisa cari tab tersangka secara
    # ------ manual di antara window-window itu -- lebih akurat/jujur daripada
    # ------ diam-diam cuma buka satu window yang belum tentu benar.
    foreach ($hw in $windows) {
        [Win32Api]::ShowWindowAsync($hw, 9) | Out-Null   # SW_RESTORE
    }
    [Win32Api]::SetForegroundWindow($windows[0]) | Out-Null

    if ($windows.Count -gt 1) {
        $handled = $false
        try { $handled = Show-TabPicker -Hwnds $windows -ProcessName $ProcessName -SuspectPid $ProcessId } catch {}
        if (-not $handled) {
            [System.Windows.Forms.MessageBox]::Show(
                $form,
                "Ditemukan $($windows.Count) window untuk browser '$ProcessName'. Semuanya sudah dimunculkan ke layar -- tab tersangka (PID $ProcessId) kemungkinan ada di salah satunya (Windows tidak menyediakan cara resmi untuk tahu window mana persisnya dari luar browser).",
                "Beberapa Window Ditemukan",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
        }
    }
}

$btnOpenSuspect.Add_Click({
    if (-not $script:SuspectPid) { return }
    if (-not (Test-ProcessIdentity -ProcessId $script:SuspectPid -ProcessName $script:SuspectName)) {
        [System.Windows.Forms.MessageBox]::Show($form, "Tersangka '$script:SuspectName' (PID $script:SuspectPid) sudah tidak berjalan, atau PID-nya sudah dipakai proses lain. Panel tersangka direset.", "Tersangka Sudah Tidak Ada",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        Reset-SuspectPanel
        return
    }
    Open-ProcessWindow -ProcessId $script:SuspectPid -ProcessName $script:SuspectName -RequireTabOrExtension $true
})

$btnKillSuspect.Add_Click({
    if (-not $script:SuspectPid) { return }
    if (-not (Test-ProcessIdentity -ProcessId $script:SuspectPid -ProcessName $script:SuspectName)) {
        [System.Windows.Forms.MessageBox]::Show($form, "Tersangka '$script:SuspectName' (PID $script:SuspectPid) sudah tidak berjalan, atau PID-nya sudah dipakai proses lain. Kill dibatalkan agar tidak salah sasaran. Panel tersangka direset.", "PID Tidak Valid",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        Reset-SuspectPanel
        return
    }
    $confirm = [System.Windows.Forms.MessageBox]::Show($form, "Hentikan proses '$script:SuspectName' (PID $script:SuspectPid) sekarang?", "Konfirmasi Kill",
        [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Warning)
    if ($confirm -ne "Yes") { return }
    $killedName = $script:SuspectName
    $killedPid = $script:SuspectPid
    try {
        Stop-Process -Id $killedPid -Force -ErrorAction Stop
        $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [KILL] '$killedName' (PID $killedPid) dihentikan manual dari panel Tersangka.")
        Add-WarningEvent -Type "Kill Manual" -Message "'$killedName' (PID $killedPid) dihentikan manual."
        $script:SuspectNotifyCounts.Remove($killedPid)
        Set-BannerState -State 'normal' -Text "Proses '$killedName' (PID $killedPid) dihentikan manual."
    } catch {
        [System.Windows.Forms.MessageBox]::Show($form, "Gagal menghentikan proses '$killedName' (PID $killedPid): $($_.Exception.Message)", "Kill Gagal",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
        return
    }
    Reset-SuspectPanel
})

$btnExcludeSuspect.Add_Click({
    if (-not $script:SuspectPid) { return }
    if (-not (Test-ProcessIdentity -ProcessId $script:SuspectPid -ProcessName $script:SuspectName)) {
        [System.Windows.Forms.MessageBox]::Show($form, "Tersangka '$script:SuspectName' (PID $script:SuspectPid) sudah tidak berjalan, atau PID-nya sudah dipakai proses lain. Panel tersangka direset.", "PID Tidak Valid",
            [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
        Reset-SuspectPanel
        return
    }
    if (-not $script:AutoKillExemptPids.Contains($script:SuspectPid)) {
        [void]$script:AutoKillExemptPids.Add($script:SuspectPid)
        $script:AutoKillExemptInfo[$script:SuspectPid] = $script:SuspectName
        $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [AUTOKILL] '$script:SuspectName' (PID $script:SuspectPid) dibebaskan dari Autokill (dari panel Tersangka). Tetap dipantau.")
    }
    $lblSuspect.Text = "Proses '$script:SuspectName' (PID $script:SuspectPid) dibebaskan dari Autokill. Tetap dipantau di Monitor Sistem."
})

$btnClearLog.Add_Click({
    $lstAlertLog.Items.Clear()
})

# =========================================================================
# ========================= TAB 4: MONITOR DISK ===========================
# =========================================================================
# Pantau ruang kosong SEMUA drive fixed (bukan removable/CD) secara berkala
# (tidak perlu secepat CPU/RAM -- disk space jarang berubah drastis dalam
# hitungan detik, jadi timer sendiri yang lebih jarang, hemat resource).

$lblDiskInfo = New-Object System.Windows.Forms.Label
$lblDiskInfo.Text = "Memantau semua drive tetap (fixed) di sistem ini. Update berkala, tidak secepat CPU/RAM."
$lblDiskInfo.Location = New-Object System.Drawing.Point(15, 15)
$lblDiskInfo.Size = New-Object System.Drawing.Size(535, 20)
$lblDiskInfo.Font = New-Object System.Drawing.Font("Segoe UI", 8, [System.Drawing.FontStyle]::Italic)
$lblDiskInfo.ForeColor = [System.Drawing.Color]::DimGray
$tabPage4.Controls.Add($lblDiskInfo)

$lblDiskWarn = New-Object System.Windows.Forms.Label
$lblDiskWarn.Text = "Ambang Peringatan (% terpakai):"
$lblDiskWarn.Location = New-Object System.Drawing.Point(15, 46)
$lblDiskWarn.AutoSize = $true
$tabPage4.Controls.Add($lblDiskWarn)

$numDiskWarnPct = New-Object System.Windows.Forms.NumericUpDown
$numDiskWarnPct.Location = New-Object System.Drawing.Point(220, 44)
$numDiskWarnPct.Width = 60
$numDiskWarnPct.Minimum = 50
$numDiskWarnPct.Maximum = 99
$numDiskWarnPct.Value = 85
$tabPage4.Controls.Add($numDiskWarnPct)

$lblDiskCrit = New-Object System.Windows.Forms.Label
$lblDiskCrit.Text = "Ambang KRITIS (% terpakai):"
$lblDiskCrit.Location = New-Object System.Drawing.Point(295, 46)
$lblDiskCrit.AutoSize = $true
$tabPage4.Controls.Add($lblDiskCrit)

$numDiskCritPct = New-Object System.Windows.Forms.NumericUpDown
$numDiskCritPct.Location = New-Object System.Drawing.Point(475, 44)
$numDiskCritPct.Width = 60
$numDiskCritPct.Minimum = 51
$numDiskCritPct.Maximum = 100
$numDiskCritPct.Value = 95
$tabPage4.Controls.Add($numDiskCritPct)

$lblDiskBusy = New-Object System.Windows.Forms.Label
$lblDiskBusy.Text = "Ambang Disk Sibuk (% waktu aktif):"
$lblDiskBusy.Location = New-Object System.Drawing.Point(15, 108)
$lblDiskBusy.AutoSize = $true
$tabPage4.Controls.Add($lblDiskBusy)

$numDiskBusyPct = New-Object System.Windows.Forms.NumericUpDown
$numDiskBusyPct.Location = New-Object System.Drawing.Point(230, 106)
$numDiskBusyPct.Width = 60
$numDiskBusyPct.Minimum = 10
$numDiskBusyPct.Maximum = 100
$numDiskBusyPct.Value = 80
$tabPage4.Controls.Add($numDiskBusyPct)

$lblDiskBusyNow = New-Object System.Windows.Forms.Label
$lblDiskBusyNow.Text = "Disk sibuk saat ini: -- %"
$lblDiskBusyNow.Location = New-Object System.Drawing.Point(310, 108)
$lblDiskBusyNow.AutoSize = $true
$lblDiskBusyNow.Font = New-Object System.Drawing.Font("Consolas", 9)
$tabPage4.Controls.Add($lblDiskBusyNow)

$chkDiskActive = New-Object System.Windows.Forms.CheckBox
$chkDiskActive.Text = "Aktifkan Monitor Disk"
$chkDiskActive.Location = New-Object System.Drawing.Point(15, 140)
$chkDiskActive.AutoSize = $true
$chkDiskActive.Checked = $true
$tabPage4.Controls.Add($chkDiskActive)

$lvDisk = New-Object System.Windows.Forms.ListView
$lvDisk.Location = New-Object System.Drawing.Point(15, 168)
$lvDisk.Size = New-Object System.Drawing.Size(535, 240)
$lvDisk.View = "Details"
$lvDisk.FullRowSelect = $true
$lvDisk.GridLines = $true
$lvDisk.BackColor = [System.Drawing.Color]::White
$lvDisk.ForeColor = [System.Drawing.Color]::Black
$lvDisk.Font = New-Object System.Drawing.Font("Segoe UI", 9)
[void]$lvDisk.Columns.Add("Drive", 60)
[void]$lvDisk.Columns.Add("Label", 110)
[void]$lvDisk.Columns.Add("Terpakai", 80)
[void]$lvDisk.Columns.Add("Total", 80)
[void]$lvDisk.Columns.Add("% Terpakai", 80)
[void]$lvDisk.Columns.Add("Status", 100)
$tabPage4.Controls.Add($lvDisk)

$lblDiskStatus = New-Object System.Windows.Forms.Label
$lblDiskStatus.Text = "Siap."
$lblDiskStatus.Location = New-Object System.Drawing.Point(15, 414)
$lblDiskStatus.Size = New-Object System.Drawing.Size(535, 40)
$lblDiskStatus.ForeColor = [System.Drawing.Color]::DimGray
$tabPage4.Controls.Add($lblDiskStatus)

# ------ State per-drive: hanya trigger log/balon saat TRANSISI status (biar
# ------ tidak spam tiap tick, sama seperti pola di Monitor Sistem/Bandwidth).
$script:DiskLastStatus = @{}   # DriveLetter -> "Normal" | "Peringatan" | "KRITIS"

# ------ State untuk deteksi KORELASI "PC Terasa Berat!" <-> "Disk Sibuk!" --
# ------ dicatat kalau keduanya terjadi dalam rentang waktu berdekatan,
# ------ BUKAN cuma dihitung sama-sama sering dalam satu hari (dua hal beda).
$script:DiskWasBusy             = $false
$script:LastPcBeratAlertTime    = $null
$script:LastDiskBusyAlertTime   = $null
$script:LastCorrelationLogTime  = $null
$script:CorrelationWindowSeconds = 45   # ------ seberapa dekat dianggap "bersamaan"

function Invoke-DiskCheck {
    if (-not $chkDiskActive.Checked) {
        # PATCH-02v2: reset state busy supaya saat diaktifkan lagi tidak
        # memicu/menahan alert keliru dari state lama.
        $script:DiskWasBusy = $false
        return
    }
    
    $warnPct = [double]$numDiskWarnPct.Value
    $critPct = [double]$numDiskCritPct.Value

    try {
        $drives = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop
    } catch {
        $lblDiskStatus.Text = "Gagal membaca info drive: $($_.Exception.Message)"
        $lblDiskStatus.ForeColor = [System.Drawing.Color]::Red
        return
    }

    $lvDisk.Items.Clear()
    $rowIndex = 0

    foreach ($d in ($drives | Sort-Object DeviceID)) {
        if (-not $d.Size -or $d.Size -eq 0) { continue }

        $totalGB = $d.Size / 1GB
        $freeGB  = $d.FreeSpace / 1GB
        $usedGB  = $totalGB - $freeGB
        $pctUsed = [math]::Round(($usedGB / $totalGB) * 100, 1)

        $status = "Normal"
        if ($pctUsed -ge $critPct) { $status = "KRITIS" }
        elseif ($pctUsed -ge $warnPct) { $status = "Peringatan" }

        $label = $d.VolumeName
        if ([string]::IsNullOrWhiteSpace($label)) { $label = "(tanpa label)" }

        $li = New-Object System.Windows.Forms.ListViewItem($d.DeviceID)
        [void]$li.SubItems.Add($label)
        [void]$li.SubItems.Add(("{0:N1} GB" -f $usedGB))
        [void]$li.SubItems.Add(("{0:N1} GB" -f $totalGB))
        [void]$li.SubItems.Add(("{0:N1} %" -f $pctUsed))
        [void]$li.SubItems.Add($status)

        if ($status -eq "KRITIS") {
            $li.BackColor = [System.Drawing.Color]::FromArgb(255, 210, 210)
            $li.ForeColor = [System.Drawing.Color]::DarkRed
        } elseif ($status -eq "Peringatan") {
            $li.BackColor = [System.Drawing.Color]::FromArgb(255, 235, 200)
            $li.ForeColor = [System.Drawing.Color]::FromArgb(150, 90, 0)
        } else {
            $li.BackColor = if ($rowIndex % 2 -eq 0) { [System.Drawing.Color]::White } else { [System.Drawing.Color]::FromArgb(245, 245, 250) }
            $li.ForeColor = [System.Drawing.Color]::Black
        }
        [void]$lvDisk.Items.Add($li)
        $rowIndex++

        # ------ Alert hanya saat TRANSISI ke Peringatan/KRITIS (bukan dari status
        # ------ yang sama berulang tiap tick), dan hanya saat level NAIK supaya
        # ------ turun balik ke Normal tidak dianggap "alert" lagi.
        $prevStatus = $script:DiskLastStatus[$d.DeviceID]
        if ($status -ne "Normal" -and $status -ne $prevStatus) {
            $msg = "Disk $($d.DeviceID) ($label) $status`: terpakai $("{0:N1}" -f $pctUsed)% ($("{0:N1}" -f $usedGB) GB / $("{0:N1}" -f $totalGB) GB)."
            $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [DISK] $msg")
            Add-WarningEvent -Type "DiskPenuh" -Message "Kapasitas disk hampir penuh."
            try {
                Invoke-WakeScreen
                $icon = if ($status -eq "KRITIS") { [System.Windows.Forms.ToolTipIcon]::Error } else { [System.Windows.Forms.ToolTipIcon]::Warning }
                $notifyIcon.ShowBalloonTip(6000, "Disk $status!", $msg, $icon)
            } catch {}
        }
        $script:DiskLastStatus[$d.DeviceID] = $status
    }

    # ------ DISK SIBUK (aktivitas, BUKAN kapasitas): satu angka agregat
    # ------ "% Disk Time" dari SEMUA physical disk (instance "_Total"),
    # ------ SENGAJA bukan per-proses -- supaya tetap ringan (satu panggilan
    # ------ CIM, bukan scan semua proses seperti Bandwidth Watcher yang
    # ------ butuh runspace terpisah karena berat).
    try {
        $diskPerf = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'" -ErrorAction Stop
        $busyPct = [double]$diskPerf.PercentDiskTime
        if ($busyPct -gt 100) { $busyPct = 100 }   # ------ counter ini bisa >100% di sistem RAID/multi-disk
        $lblDiskBusyNow.Text = "Disk sibuk saat ini: {0:N0} %" -f $busyPct

        $busyThreshold = [double]$numDiskBusyPct.Value
        $isBusyNow = $busyPct -ge $busyThreshold

        if ($isBusyNow -and -not $script:DiskWasBusy) {
            $now = Get-Date
            $msg = "Disk sedang sibuk: {0:N0}% waktu aktif (ambang {1:N0}%)." -f $busyPct, $busyThreshold
            $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [DISKSIBUK] $msg")
            Add-WarningEvent -Type "DiskSibuk" -Message "Aktivitas disk tinggi."
            try {
                Invoke-WakeScreen
                $notifyIcon.ShowBalloonTip(6000, "Disk Sibuk!", $msg, [System.Windows.Forms.ToolTipIcon]::Warning)
            } catch {}
            $script:LastDiskBusyAlertTime = $now

            # ------ KORELASI: cek apakah "PC Terasa Berat!" juga baru saja terjadi
            # ------ (dalam $script:CorrelationWindowSeconds detik terakhir). Kalau
            # ------ ya, dan belum dicatat baru-baru ini (cooldown terpisah supaya
            # ------ tidak dobel-catat insiden yang sama), catat sebagai korelasi.
            if ($script:LastPcBeratAlertTime -and
                (($now - $script:LastPcBeratAlertTime).TotalSeconds -le $script:CorrelationWindowSeconds) -and
                (-not $script:LastCorrelationLogTime -or ($now - $script:LastCorrelationLogTime).TotalSeconds -ge 60)) {
                $corrMsg = "KORELASI terdeteksi: 'PC Terasa Berat!' dan 'Disk Sibuk!' terjadi dalam rentang $($script:CorrelationWindowSeconds) detik -- disk yang sibuk kemungkinan penyebab/berkaitan dengan beratnya sistem."
                $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [KORELASI] $corrMsg")
                Add-WarningEvent -Type "Korelasi" -Message "Sistem berat berkorelasi dengan disk sibuk."
                $script:LastCorrelationLogTime = $now
            }
        }
        $script:DiskWasBusy = $isBusyNow
    } catch {
        $lblDiskBusyNow.Text = "Disk sibuk saat ini: (gagal baca)"
    }

    $lblDiskStatus.Text = "Update terakhir: $(Get-Date -Format 'HH:mm:ss'). $($lvDisk.Items.Count) drive terpantau."
    $lblDiskStatus.ForeColor = [System.Drawing.Color]::DimGray
}

# =========================================================================
# ============ PENGATURAN: SIMPAN & MUAT DARI REGISTRY (HKCU) ============
# =========================================================================
# Semua kontrol pengaturan (checkbox & angka pilihan) disimpan ke
# HKCU:\Software\ProcessRAMKiller supaya preferensi user tidak reset
# tiap kali aplikasi dibuka ulang. Checkbox disimpan sebagai 0/1 karena
# registry Windows tidak punya tipe boolean native.

$script:RegPath = "HKCU:\Software\ProcessRAMKiller"

function Initialize-SettingsRegistry {
    if (-not (Test-Path $script:RegPath)) {
        try { New-Item -Path $script:RegPath -Force -ErrorAction Stop | Out-Null } catch {}
    }
}

function Save-Setting {
    param([string]$Name, $Value)
    try {
        Initialize-SettingsRegistry
        Set-ItemProperty -Path $script:RegPath -Name $Name -Value $Value -ErrorAction Stop
    } catch {}
}

function Get-SavedSetting {
    param([string]$Name, $Default)
    try {
        $item = Get-ItemProperty -Path $script:RegPath -Name $Name -ErrorAction Stop
        return $item.$Name
    } catch {
        return $Default
    }
}

# ------ Muat nilai tersimpan (kalau ada) ke tiap kontrol, menimpa nilai default bawaan
$numMin.Value    = [int](Get-SavedSetting -Name "RamMinMB" -Default $numMin.Value)
$numMax.Value    = [int](Get-SavedSetting -Name "RamMaxMB" -Default $numMax.Value)
$chkChrome.Checked  = ([int](Get-SavedSetting -Name "FilterChrome"  -Default ([int]$chkChrome.Checked)))  -ne 0
$chkEdge.Checked    = ([int](Get-SavedSetting -Name "FilterEdge"    -Default ([int]$chkEdge.Checked)))    -ne 0
$chkFirefox.Checked = ([int](Get-SavedSetting -Name "FilterFirefox" -Default ([int]$chkFirefox.Checked))) -ne 0

$numTopN.Value      = [int](Get-SavedSetting -Name "TopN" -Default $numTopN.Value)
$chkOnlyHung.Checked = ([int](Get-SavedSetting -Name "OnlyHung" -Default ([int]$chkOnlyHung.Checked))) -ne 0

$numThreshCpu.Value    = [int](Get-SavedSetting -Name "ThreshCpu"     -Default $numThreshCpu.Value)
$numThreshMem.Value    = [int](Get-SavedSetting -Name "ThreshMemFree" -Default $numThreshMem.Value)
$numThreshDrift.Value  = [int](Get-SavedSetting -Name "ThreshDriftMs" -Default $numThreshDrift.Value)
$numThreshConsec.Value = [int](Get-SavedSetting -Name "ThreshConsec"  -Default $numThreshConsec.Value)
$chkMonitorActive.Checked = ([int](Get-SavedSetting -Name "MonitorActive" -Default ([int]$chkMonitorActive.Checked))) -ne 0
$chkAutoKillSuspect.Checked = ([int](Get-SavedSetting -Name "AutoKillSuspect" -Default ([int]$chkAutoKillSuspect.Checked))) -ne 0

# Perbarui teks CheckBox agar menampilkan nilai threshold dari Registry
$savedThreshVal = [int](Get-SavedSetting -Name "AutoKillThreshold" -Default 3)
$chkAutoKillSuspect.Text = "Aktifkan Autokill Tersangka Tab Browser -- setelah $($savedThreshVal)x balon notifikasi"

$numDiskWarnPct.Value = [int](Get-SavedSetting -Name "DiskWarnPct" -Default $numDiskWarnPct.Value)
$numDiskCritPct.Value = [int](Get-SavedSetting -Name "DiskCritPct" -Default $numDiskCritPct.Value)
$numDiskBusyPct.Value = [int](Get-SavedSetting -Name "DiskBusyPct" -Default $numDiskBusyPct.Value)
$chkDiskActive.Checked = ([int](Get-SavedSetting -Name "DiskActive" -Default ([int]$chkDiskActive.Checked))) -ne 0
# ------ Simpan otomatis ke registry tiap kali user mengubah nilai kontrol ini
$numMin.Add_ValueChanged({ Save-Setting -Name "RamMinMB" -Value ([int]$numMin.Value) })
$numMax.Add_ValueChanged({ Save-Setting -Name "RamMaxMB" -Value ([int]$numMax.Value) })
$chkChrome.Add_CheckedChanged({ Save-Setting -Name "FilterChrome" -Value ([int]$chkChrome.Checked) })
$chkEdge.Add_CheckedChanged({ Save-Setting -Name "FilterEdge" -Value ([int]$chkEdge.Checked) })
$chkFirefox.Add_CheckedChanged({ Save-Setting -Name "FilterFirefox" -Value ([int]$chkFirefox.Checked) })

$numTopN.Add_ValueChanged({ Save-Setting -Name "TopN" -Value ([int]$numTopN.Value) })
$chkOnlyHung.Add_CheckedChanged({ Save-Setting -Name "OnlyHung" -Value ([int]$chkOnlyHung.Checked) })

$numThreshCpu.Add_ValueChanged({ Save-Setting -Name "ThreshCpu" -Value ([int]$numThreshCpu.Value) })
$numThreshMem.Add_ValueChanged({ Save-Setting -Name "ThreshMemFree" -Value ([int]$numThreshMem.Value) })
$numThreshDrift.Add_ValueChanged({ Save-Setting -Name "ThreshDriftMs" -Value ([int]$numThreshDrift.Value) })
$numThreshConsec.Add_ValueChanged({ Save-Setting -Name "ThreshConsec" -Value ([int]$numThreshConsec.Value) })
$chkMonitorActive.Add_CheckedChanged({ 
    Save-Setting -Name "MonitorActive" -Value ([int]$chkMonitorActive.Checked)
    if ($script:trayItemMonitor -and $chkMonitorActive) { $script:trayItemMonitor.Checked = $chkMonitorActive.Checked }
})
$chkAutoKillSuspect.Add_CheckedChanged({ 
    Save-Setting -Name "AutoKillSuspect" -Value ([int]$chkAutoKillSuspect.Checked)
    if ($script:trayItemAutoKill -and $chkAutoKillSuspect) { $script:trayItemAutoKill.Checked = $chkAutoKillSuspect.Checked }
})

$numDiskWarnPct.Add_ValueChanged({ Save-Setting -Name "DiskWarnPct" -Value ([int]$numDiskWarnPct.Value) })
$numDiskCritPct.Add_ValueChanged({ Save-Setting -Name "DiskCritPct" -Value ([int]$numDiskCritPct.Value) })
$numDiskBusyPct.Add_ValueChanged({ Save-Setting -Name "DiskBusyPct" -Value ([int]$numDiskBusyPct.Value) })
$chkDiskActive.Add_CheckedChanged({ Save-Setting -Name "DiskActive" -Value ([int]$chkDiskActive.Checked) })

# =========================================================================
# ================= GRAFIK MEMORY USAGE (gaya Task Manager) ==============
# =========================================================================
# Panel di sisi kanan window: grafik area ungu (warna khas panel Memory di
# Task Manager > Performance). Kecepatan update bisa dipilih (0,5 / 1 / 3
# detik), rentang waktu tampil bisa dipilih (10 / 20 detik). Toggle tampil/
# sembunyi lewat menu "Tampilan" > "Grafik Memory" -- window otomatis
# melebar/menyempit mengikuti.
#
# Sumbu X digambar berdasarkan WAKTU SEBENARNYA tiap sampel (bukan sekadar
# urutan sampel), jadi ganti kecepatan update tidak merusak riwayat yang
# sudah ada dan skala waktunya tetap akurat.
#
# PENTING soal performa (pelajaran dari fitur bandwidth yang dulu bikin lag):
# data diambil lewat GlobalMemoryStatusEx (native, mikrodetik), BUKAN WMI/CIM,
# jadi aman berjalan sampai tiap 0,5 detik di UI thread tanpa membebani aplikasi.

$script:FormWidthNoGraph   = 600
$script:FormWidthWithGraph = 916
$script:MemHistory      = New-Object 'System.Collections.Generic.List[double]'   # persen terpakai
$script:MemTimes        = New-Object 'System.Collections.Generic.List[double]'   # waktu sampel (detik sejak app start)
$script:MemClock        = [System.Diagnostics.Stopwatch]::StartNew()
$script:MemGraphSeconds = 10
$savedGraphSeconds = [int](Get-SavedSetting -Name "GraphSeconds" -Default 10)
if ($savedGraphSeconds -in @(10, 20, 30)) { $script:MemGraphSeconds = [int]$savedGraphSeconds }
$script:MemSampleMs     = 1000
$script:MemTotalBytes   = 0.0
$script:MemUsedBytes    = 0.0

# ------ Bar kontrol BERSAMA (Rentang/Kecepatan) -- dipakai ketiga grafik
# ------ (Memory, CPU, Disk Read/Write) sekaligus, makanya dikeluarkan dari
# ------ panel Memory supaya tidak terkesan cuma milik grafik Memory.
# ------ Tombol screenshot juga di sini, mengambil gambar SEMUA grafik yang
# ------ sedang tampil jadi satu file gabungan.
$script:GraphSidebarTopY = 38
$script:GraphControlsBarH = 70

$pnlGraphControls = New-Object System.Windows.Forms.Panel
$pnlGraphControls.Location = New-Object System.Drawing.Point(582, $script:GraphSidebarTopY)
$pnlGraphControls.Size = New-Object System.Drawing.Size(306, $script:GraphControlsBarH)
$pnlGraphControls.BorderStyle = "FixedSingle"
$pnlGraphControls.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($pnlGraphControls)

$lblMemPhase = New-Object System.Windows.Forms.Label
$lblMemPhase.Text = "Rentang:"
$lblMemPhase.Location = New-Object System.Drawing.Point(6, 9)
$lblMemPhase.AutoSize = $true
$pnlGraphControls.Controls.Add($lblMemPhase)

$cmbMemPhase = New-Object System.Windows.Forms.ComboBox
$cmbMemPhase.DropDownStyle = "DropDownList"
$cmbMemPhase.Location = New-Object System.Drawing.Point(60, 6)
$cmbMemPhase.Width = 75
$cmbMemPhase.Items.AddRange(@("10 detik", "20 detik", "30 detik"))
$cmbMemPhase.SelectedIndex = 0
$pnlGraphControls.Controls.Add($cmbMemPhase)

# Event Handler untuk merubah Rentang Waktu Grafik (10 / 20 / 30 detik)
$cmbMemPhase.Add_SelectedIndexChanged({
    try {
        $parsed = 10
        if ($cmbMemPhase.SelectedItem) {
            $txt = $cmbMemPhase.SelectedItem.ToString() -replace '[^0-9]', ''
            if ($txt) { $parsed = [int]$txt }
        }
        $script:MemGraphSeconds = $parsed
        
        # Simpan ke Registry
        Save-Setting -Name "GraphSeconds" -Value $parsed
        
        # Paksa ketiga grafik untuk menggambar ulang saat itu juga
        if ($pnlMemChart) { $pnlMemChart.Invalidate() }
        if ($pnlCpuChart) { $pnlCpuChart.Invalidate() }
        if ($pnlDiskIoChart) { $pnlDiskIoChart.Invalidate() }
    } catch {}
})


# ------ Ganti rentang waktu (sumbu X) ketiga grafik sekaligus -- cukup ubah
# ------ $script:MemGraphSeconds, karena Draw-MemGraph/Draw-GenericGraph
# ------ membacanya langsung tiap kali di-Invalidate. Invalidate semua chart
# ------ supaya perubahan rentang langsung kelihatan, tidak menunggu tick berikutnya.


$lblMemSpeed = New-Object System.Windows.Forms.Label
$lblMemSpeed.Text = "Kecepatan:"
$lblMemSpeed.Location = New-Object System.Drawing.Point(145, 9)
$lblMemSpeed.AutoSize = $true
$pnlGraphControls.Controls.Add($lblMemSpeed)

$cmbMemSpeed = New-Object System.Windows.Forms.ComboBox
$cmbMemSpeed.DropDownStyle = "DropDownList"
$cmbMemSpeed.Location = New-Object System.Drawing.Point(215, 6)
$cmbMemSpeed.Width = 82
$cmbMemSpeed.Items.AddRange(@("0,1 detik", "0,2 detik", "0,3 detik", "0,4 detik", "0,5 detik", "1 detik", "3 detik"))
$cmbMemSpeed.SelectedIndex = 1
$pnlGraphControls.Controls.Add($cmbMemSpeed)

# Event Handler untuk merubah Kecepatan Refresh Grafik
$cmbMemSpeed.Add_SelectedIndexChanged({
    try {
        # Dapatkan interval dalam milidetik
        $newInterval = Get-GraphSpeedMs
        
        # Simpan ke Registry
        Save-Setting -Name "GraphSpeedMs" -Value $newInterval
        
        # Update Timer Grafik
        if ($memGraphTimer) {
            $wasRunning = $memGraphTimer.Enabled
            $memGraphTimer.Stop()
            $memGraphTimer.Interval = $newInterval
            if ($wasRunning) { $memGraphTimer.Start() }
        }
        
        # Update Label Keterangan di bawah Grafik Memory
        if ($lblMemCaption -and $cmbMemSpeed.SelectedItem) {
            $lblMemCaption.Text = "Update tiap $($cmbMemSpeed.SelectedItem.ToString())."
        }

        # Paksa grafik gambar ulang agar transisi terasa instan
        if ($pnlMemChart) { $pnlMemChart.Invalidate() }
        if ($pnlCpuChart) { $pnlCpuChart.Invalidate() }
        if ($pnlDiskIoChart) { $pnlDiskIoChart.Invalidate() }
        
    } catch {}
})


# ------ Ubah teks seperti "0,2 detik" / "1 detik" menjadi interval timer
# ------ dalam milidetik. Koma dipakai sebagai desimal (gaya Indonesia), jadi
# ------ diganti ke titik dulu sebelum di-parse sebagai double.
# === PATCH SPEED FIX START ===
# Fungsi pengganti yang mem-parse teks secara manual tanpa bergantung pada
# CultureInfo sistem (mencegah "0,1" dibaca sebagai 1 ms atau gagal parse).
function Get-GraphSpeedMs {
    if (-not $cmbMemSpeed.SelectedItem) { return 1000 }
    
    # Ambil teks, misal: "0,1 detik" -> "0.1"
    $txt = $cmbMemSpeed.SelectedItem.ToString().ToLower()
    $txt = $txt -replace 'detik', '' -replace ',', '.'
    $txt = $txt.Trim()
    
    $seconds = 1.0
    if ([double]::TryParse($txt, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$seconds)) {
        $ms = [int]([Math]::Round($seconds * 1000))
        if ($ms -lt 50) { $ms = 50 } # Proteksi minimal
        return $ms
    }
    return 1000
}
# === PATCH SPEED FIX END ===

# ------ Ganti kecepatan refresh grafik langsung saat combo diubah, tanpa
# ------ perlu restart aplikasi. $memGraphTimer dibuat belakangan (di bagian
# ------ FUNGSI PENDUKUNG MONITOR SISTEM), tapi handler ini aman dipasang di
# ------ sini karena baru benar-benar jalan setelah user mengklik combo --
# ------ pada saat itu seluruh script (termasuk $memGraphTimer) sudah selesai dimuat.


$btnScreenshotGraphs = New-Object System.Windows.Forms.Button
$btnScreenshotGraphs.Text = "Screenshot Grafik"
$btnScreenshotGraphs.Location = New-Object System.Drawing.Point(6, 34)
$btnScreenshotGraphs.Size = New-Object System.Drawing.Size(140, 28)

# =========================================================================
# === PATCH SCREENSHOT START ===
# =========================================================================
# === PATCH SCREENSHOT END ===



function Invoke-TakeGraphScreenshot {
    try {
        $panels = @()
        if ($menuItemMemGraph.Checked -and $pnlMem.Visible) { $panels += $pnlMem }
        if ($menuItemCpuGraph.Checked -and $pnlCpu.Visible) { $panels += $pnlCpu }
        if ($menuItemDiskIoGraph.Checked -and $pnlDiskIo.Visible) { $panels += $pnlDiskIo }

        if ($panels.Count -eq 0) {
            [System.Windows.Forms.MessageBox]::Show("Tidak ada grafik yang sedang ditampilkan.", "Screenshot Gagal", "OK", "Information") | Out-Null
            return
        }

        $totalWidth = 0
        $totalHeight = 0
        foreach ($p in $panels) {
            if ($p.Width -gt $totalWidth) { $totalWidth = $p.Width }
            $totalHeight += $p.Height + 5
        }

        $bmp = New-Object System.Drawing.Bitmap($totalWidth, $totalHeight)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        
        try {
            $g.Clear([System.Drawing.Color]::White)
            $currentY = 0
            foreach ($p in $panels) {
                $panelBmp = New-Object System.Drawing.Bitmap($p.Width, $p.Height)
                $p.DrawToBitmap($panelBmp, (New-Object System.Drawing.Rectangle(0, 0, $p.Width, $p.Height)))
                $g.DrawImage($panelBmp, 0, $currentY)
                $panelBmp.Dispose()
                $currentY += $p.Height + 5
            }
        } finally {
            $g.Dispose()
        }

        $savedPath = Get-SavedSetting -Name "ScreenshotPath" -Default ([Environment]::GetFolderPath("MyPictures"))
        if (-not (Test-Path -LiteralPath $savedPath)) { $savedPath = [Environment]::GetFolderPath("MyPictures") }
        
        $fileName = "RAMKiller_Graph_$(Get-Date -Format 'yyyyMMdd_HHmmss').png"
        $fullPath = [System.IO.Path]::Combine($savedPath, $fileName)
        
        $bmp.Save($fullPath, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        
        [System.Windows.Forms.MessageBox]::Show("Screenshot berhasil disimpan di:`n$fullPath", "Sukses", "OK", "Information") | Out-Null
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal mengambil screenshot: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
    }
}

$btnScreenshotGraphs.Add_Click({ Invoke-TakeGraphScreenshot })

$pnlGraphControls.Controls.Add($btnScreenshotGraphs)

# ------ Tombol Rekam GIF & Dropdown FPS (Sisi Kanan Atas)

$btnRecordGif = New-Object System.Windows.Forms.Button
$btnRecordGif.Text = "Rekam GIF"
$btnRecordGif.Location = New-Object System.Drawing.Point(152, 33)
$btnRecordGif.Size = New-Object System.Drawing.Size(145, 25)
$btnRecordGif.BackColor = [System.Drawing.Color]::LightCoral

# =========================================================================
function Save-AnimatedGifWpf {
    param(
        [System.Collections.Generic.List[System.Drawing.Bitmap]]$Frames,
        [string]$FilePath,
        [int]$DelayMs = 500
    )
    if ($Frames.Count -eq 0) { return }

    $encoder = New-Object System.Windows.Media.Imaging.GifBitmapEncoder
    
    # Set delay per frame (1/100 detik)
    $metaData = New-Object System.Windows.Media.Imaging.BitmapMetadata("gif")
    try { $metaData.SetQuery("/grctlext/Delay", [UInt16]($DelayMs / 10)) } catch {}

    foreach ($bmp in $Frames) {
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        $ms.Position = 0
        
        $decoder = [System.Windows.Media.Imaging.BitmapDecoder]::Create($ms, [System.Windows.Media.Imaging.BitmapCreateOptions]::None, [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad)
        $wpfBmp = $decoder.Frames[0]
        
        if ($null -ne $metaData) {
            try { $wpfBmp.Metadata = $metaData } catch {}
        }
        
        $encoder.Frames.Add($wpfBmp)
        $ms.Dispose()
    }

    # Simpan hasil encoder WPF ke MemoryStream sementara
    $tempMs = New-Object System.IO.MemoryStream
    $encoder.Save($tempMs)
    $gifBytes = $tempMs.ToArray()
    $tempMs.Dispose()

    # --- SUNTIKKAN INFINITE LOOP (Netscape Extension) ---
    # Struktur byte: 0x21 0xFF 0x0B 'N' 'E' 'T' 'S' 'C' 'A' 'P' 'E' '2' '.' '0' 0x03 0x01 0x00 0x00 0x00
    $loopBytes = [byte[]](0x21, 0xFF, 0x0B, 0x4E, 0x45, 0x54, 0x53, 0x43, 0x41, 0x50, 0x45, 0x32, 0x2E, 0x30, 0x03, 0x01, 0x00, 0x00, 0x00)

    # Cari posisi byte pertama setelah blok "Global Color Table" untuk menyisipkan
    # Header GIF: 3 byte Header + 7 byte Logical Screen Descriptor
    $packedByte = $gifBytes[10]
    $hasGct = ($packedByte -band 0x80) -ne 0
    $gctSize = 0
    if ($hasGct) {
        $gctBits = $packedByte -band 0x07
        $gctSize = 3 * [Math]::Pow(2, ($gctBits + 1))
    }
    
    $insertPos = 13 + $gctSize # 13 = 6 (Header+Descriptor) + 7

    # Buat file baru dan tulis byte secara manual
    $fs = [System.IO.File]::Create($FilePath)
    try {
        # Tulis dari awal sampai sebelum insertPos
        $fs.Write($gifBytes, 0, $insertPos)
        # Tulis byte loop
        $fs.Write($loopBytes, 0, $loopBytes.Length)
        # Tulis sisanya
        $remaining = $gifBytes.Length - $insertPos
        if ($remaining -gt 0) {
            $fs.Write($gifBytes, $insertPos, $remaining)
        }
    } finally {
        $fs.Close()
    }
}

# =========================================================================
# === PATCH REKAM GIF START ===

# Durasi rekaman dalam detik
$DurationSec = 10

$btnRecordGif.Add_Click({
    if ($script:IsRecordingGif) { return }

    # Baca FPS dari preferensi (registry)
    $fpsStr = Get-SavedSetting -Name "GifFps" -Default "2 FPS"
    $fps = [int]($fpsStr -replace '[^0-9]', '')
    if ($fps -le 0) { $fps = 2 }
    
    # Hitung total frame yang dibutuhkan (10 detik * FPS)
    $totalFrames = $DurationSec * $fps
    
    # Interval waktu antar frame yang diinginkan (ms)
    $delayMs = [int](1000 / $fps)

    # --- Form Progress ---
    $progForm = New-Object System.Windows.Forms.Form
    $progForm.Text = "Merekam Grafik (GIF Animasi)"
    $progForm.Size = New-Object System.Drawing.Size(360, 140)
    $progForm.StartPosition = "CenterParent"
    $progForm.FormBorderStyle = "FixedDialog"
    $progForm.MaximizeBox = $false
    $progForm.MinimizeBox = $false
    $progForm.ControlBox = $false
    try { $progForm.Icon = $script:AppIcon } catch {}

    $lblProg = New-Object System.Windows.Forms.Label
    $lblProg.Text = "Merekam 0 / $totalFrames frame..."
    $lblProg.Location = New-Object System.Drawing.Point(15, 20)
    $lblProg.AutoSize = $true
    $progForm.Controls.Add($lblProg)

    $progressBar = New-Object System.Windows.Forms.ProgressBar
    $progressBar.Location = New-Object System.Drawing.Point(15, 50)
    $progressBar.Size = New-Object System.Drawing.Size(310, 23)
    $progressBar.Minimum = 0
    $progressBar.Maximum = $totalFrames
    $progressBar.Value = 0
    $progForm.Controls.Add($progressBar)

    $btnCancelRecord = New-Object System.Windows.Forms.Button
    $btnCancelRecord.Text = "Batal"
    $btnCancelRecord.Location = New-Object System.Drawing.Point(240, 80)
    $btnCancelRecord.Size = New-Object System.Drawing.Size(85, 25)
    $btnCancelRecord.Add_Click({
        $script:IsRecordingGif = $false
        $progForm.Close()
    })
    $progForm.Controls.Add($btnCancelRecord)

    $script:IsRecordingGif = $true
    $script:GifFrames = New-Object 'System.Collections.Generic.List[System.Drawing.Bitmap]'
    
    # Timer Perekam Frame
    $recordTimer = New-Object System.Windows.Forms.Timer
    $recordTimer.Interval = $delayMs
    
    # Stopwatch untuk memastikan frame tidak menumpuk jika sistem lag
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $nextFrameTime = $delayMs
    
    $recordTimer.Add_Tick({
        if (-not $script:IsRecordingGif) {
            $recordTimer.Stop()
            return
        }

        # Abaikan tick jika belum mencapai waktunya (mencegah frame ganda jika UI freeze)
        if ($stopwatch.ElapsedMilliseconds -lt $nextFrameTime) { return }

        # Tangkap 3 GRAFIK (Memory, CPU, Disk) dan gabungkan
        $panels = @()
        if ($menuItemMemGraph.Checked -and $pnlMem.Visible) { $panels += $pnlMem }
        if ($menuItemCpuGraph.Checked -and $pnlCpu.Visible) { $panels += $pnlCpu }
        if ($menuItemDiskIoGraph.Checked -and $pnlDiskIo.Visible) { $panels += $pnlDiskIo }

        if ($panels.Count -eq 0) {
            $script:IsRecordingGif = $false
            $recordTimer.Stop()
            $progForm.Close()
            [System.Windows.Forms.MessageBox]::Show("Tidak ada grafik aktif untuk direkam.", "Batal", "OK", "Warning") | Out-Null
            return
        }

        # Gabungkan panel menjadi 1 bitmap (Vertikal)
        $totalWidth = 0
        $totalHeight = 0
        foreach ($p in $panels) {
            if ($p.Width -gt $totalWidth) { $totalWidth = $p.Width }
            $totalHeight += $p.Height + 5
        }

        $frameBmp = New-Object System.Drawing.Bitmap($totalWidth, $totalHeight)
        $g = [System.Drawing.Graphics]::FromImage($frameBmp)
        try {
            $g.Clear([System.Drawing.Color]::White)
            $currentY = 0
            foreach ($p in $panels) {
                $panelBmp = New-Object System.Drawing.Bitmap($p.Width, $p.Height)
                $p.DrawToBitmap($panelBmp, (New-Object System.Drawing.Rectangle(0, 0, $p.Width, $p.Height)))
                $g.DrawImage($panelBmp, 0, $currentY)
                $panelBmp.Dispose()
                $currentY += $p.Height + 5
            }
        } finally {
            $g.Dispose()
        }
        
        # Simpan frame ke list
        [void]$script:GifFrames.Add($frameBmp)

        $progressBar.Value++
        $lblProg.Text = "Merekam $($progressBar.Value) / $totalFrames frame..."
        
        # Jadwalkan waktu untuk frame berikutnya
        $nextFrameTime += $delayMs

        if ($progressBar.Value -ge $totalFrames) {
            $recordTimer.Stop()
            $script:IsRecordingGif = $false
            $progForm.Close()

            # --- Simpan GIF Animasi ---
            $savedGifPath = Get-SavedSetting -Name "GifPath" -Default ([Environment]::GetFolderPath("MyPictures"))
            if (-not (Test-Path -LiteralPath $savedGifPath)) { $savedGifPath = [Environment]::GetFolderPath("MyPictures") }
            
            $fileName = "RAMKiller_Anim_$(Get-Date -Format 'yyyyMMdd_HHmmss').gif"
            $fullPath = [System.IO.Path]::Combine($savedGifPath, $fileName)
            
            try {
                if ($script:GifFrames.Count -gt 0) {
                    Save-AnimatedGifWpf -Frames $script:GifFrames -FilePath $fullPath -DelayMs $delayMs
                    if (([int](Get-SavedSetting -Name "OpenGifAfterRecord" -Default 0)) -ne 0) {
                        try { Invoke-Item -LiteralPath $fullPath } catch {}
                    }
                    [System.Windows.Forms.MessageBox]::Show("Animasi GIF ($DurationSec detik) berhasil disimpan di:`n$fullPath", "Sukses", "OK", "Information") | Out-Null
                }
            } catch {
                [System.Windows.Forms.MessageBox]::Show("Gagal menyimpan GIF: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
            } finally {
                foreach ($f in $script:GifFrames) { $f.Dispose() }
                $script:GifFrames.Clear()
            }
        }
    })

    $recordTimer.Start()
    [void]$progForm.ShowDialog()
    
    $recordTimer.Stop()
    $recordTimer.Dispose()
    if ($script:GifFrames.Count -gt 0) {
        foreach ($f in $script:GifFrames) { $f.Dispose() }
        $script:GifFrames.Clear()
    }
})

# === PATCH REKAM GIF END ===

















$pnlGraphControls.Controls.Add($btnRecordGif)

# ------ Panel Memory
$script:MemPanelTopY = $script:GraphSidebarTopY + $script:GraphControlsBarH + 8

$pnlMem = New-Object System.Windows.Forms.Panel
$pnlMem.Location = New-Object System.Drawing.Point(582, $script:MemPanelTopY)
$script:MemChartH = Get-ScaledGraphSize 140
$script:MemHeaderH = 60
$script:MemPanelH = $script:MemHeaderH + $script:MemChartH + 10 + 84 + 4 + 20 + 6
$pnlMem.Size = New-Object System.Drawing.Size(306, $script:MemPanelH)
$pnlMem.BorderStyle = "FixedSingle"
$pnlMem.BackColor = [System.Drawing.Color]::White
$form.Controls.Add($pnlMem)

$lblMemTitle = New-Object System.Windows.Forms.Label
$lblMemTitle.Text = "Memory"
$lblMemTitle.Location = New-Object System.Drawing.Point(8, 6)
$lblMemTitle.AutoSize = $true
$lblMemTitle.Font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
$pnlMem.Controls.Add($lblMemTitle)

$lblMemValue = New-Object System.Windows.Forms.Label
$lblMemValue.Text = "-- GB / -- GB"
$lblMemValue.Location = New-Object System.Drawing.Point(8, 34)
$lblMemValue.Size = New-Object System.Drawing.Size(288, 20)
$lblMemValue.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
$lblMemValue.ForeColor = [System.Drawing.Color]::FromArgb(139, 18, 174)
$pnlMem.Controls.Add($lblMemValue)

$pnlMemChart = New-Object System.Windows.Forms.Panel
$pnlMemChart.Location = New-Object System.Drawing.Point(8, $script:MemHeaderH)
$pnlMemChart.Size = New-Object System.Drawing.Size(288, $script:MemChartH)
$pnlMem.Controls.Add($pnlMemChart)

try {
    $dbProp = [System.Windows.Forms.Control].GetProperty("DoubleBuffered", [System.Reflection.BindingFlags]"Instance,NonPublic")
    $dbProp.SetValue($pnlMemChart, $true, $null)
} catch {}

$lblMemStats = New-Object System.Windows.Forms.Label
$lblMemStats.Text = ""
$lblMemStats.Location = New-Object System.Drawing.Point(8, ($script:MemHeaderH + $script:MemChartH + 10))
$lblMemStats.Size = New-Object System.Drawing.Size(288, 84)
$lblMemStats.Font = New-Object System.Drawing.Font("Consolas", 9.5)
$pnlMem.Controls.Add($lblMemStats)

$lblMemCaption = New-Object System.Windows.Forms.Label
$lblMemCaption.Text = "Update tiap 1 detik."
$lblMemCaption.Location = New-Object System.Drawing.Point(8, ($script:MemHeaderH + $script:MemChartH + 10 + 84 + 4))
$lblMemCaption.Size = New-Object System.Drawing.Size(288, 20)
$lblMemCaption.Font = New-Object System.Drawing.Font("Segoe UI", 7.5)
$lblMemCaption.ForeColor = [System.Drawing.Color]::DimGray
$pnlMem.Controls.Add($lblMemCaption)

# ------ Panel CPU & Disk (Fungsi Pembuat Panel)
function New-CompactGraphPanel {
    param([string]$Title, [int]$Y, [System.Drawing.Color]$Color)

    $pnl = New-Object System.Windows.Forms.Panel
    $pnl.Location = New-Object System.Drawing.Point(582, $Y)
    $script:CompactChartH = Get-ScaledGraphSize 104
    $script:CompactPanelH = 54 + $script:CompactChartH + 8
    $pnl.Size = New-Object System.Drawing.Size(306, $script:CompactPanelH)
    $pnl.BorderStyle = "FixedSingle"
    $pnl.BackColor = [System.Drawing.Color]::White
    $pnl.Visible = $false
    $form.Controls.Add($pnl)

    $lblTitle = New-Object System.Windows.Forms.Label
    $lblTitle.Text = $Title
    $lblTitle.Location = New-Object System.Drawing.Point(8, 6)
    $lblTitle.AutoSize = $true
    $lblTitle.Font = New-Object System.Drawing.Font("Segoe UI", 11, [System.Drawing.FontStyle]::Bold)
    $pnl.Controls.Add($lblTitle)

    $lblValue = New-Object System.Windows.Forms.Label
    $lblValue.Text = "--"
    $lblValue.Location = New-Object System.Drawing.Point(8, 30)
    $lblValue.Size = New-Object System.Drawing.Size(288, 20)
    $lblValue.Font = New-Object System.Drawing.Font("Segoe UI", 9.5)
    $lblValue.ForeColor = $Color
    $pnl.Controls.Add($lblValue)

    $pnlChart = New-Object System.Windows.Forms.Panel
    $pnlChart.Location = New-Object System.Drawing.Point(8, 54)
    $pnlChart.Size = New-Object System.Drawing.Size(288, $script:CompactChartH)
    $pnl.Controls.Add($pnlChart)

    try {
        $dbProp = [System.Windows.Forms.Control].GetProperty("DoubleBuffered", [System.Reflection.BindingFlags]"Instance,NonPublic")
        $dbProp.SetValue($pnlChart, $true, $null)
    } catch {}

    return [PSCustomObject]@{ Panel = $pnl; ValueLabel = $lblValue; Chart = $pnlChart }
}

$script:CpuPanelY = $script:MemPanelTopY + $script:MemPanelH + 10
$cpuPanelObj = New-CompactGraphPanel -Title "CPU" -Y $script:CpuPanelY -Color ([System.Drawing.Color]::FromArgb(0, 110, 200))
$pnlCpu = $cpuPanelObj.Panel
$lblCpuValue = $cpuPanelObj.ValueLabel
$pnlCpuChart = $cpuPanelObj.Chart
$script:CpuGraphHistory = New-Object 'System.Collections.Generic.List[double]'
$script:CpuGraphTimes   = New-Object 'System.Collections.Generic.List[double]'
$script:PrevCpuIdle   = $null
$script:PrevCpuKernel = $null
$script:PrevCpuUser   = $null

$script:DiskIoPanelY = $script:CpuPanelY + $script:CompactPanelH + 10
$diskIoPanelObj = New-CompactGraphPanel -Title "Disk Read/Write" -Y $script:DiskIoPanelY -Color ([System.Drawing.Color]::FromArgb(0, 150, 90))
$pnlDiskIo = $diskIoPanelObj.Panel
$lblDiskIoValue = $diskIoPanelObj.ValueLabel
$pnlDiskIoChart = $diskIoPanelObj.Chart
$script:DiskReadHistory  = New-Object 'System.Collections.Generic.List[double]'
$script:DiskWriteHistory = New-Object 'System.Collections.Generic.List[double]'
$script:DiskIoTimes      = New-Object 'System.Collections.Generic.List[double]'
$script:DiskIoCountersReady = $false

try {
    $script:DiskReadCounter  = New-Object System.Diagnostics.PerformanceCounter("PhysicalDisk", "Disk Read Bytes/sec", "_Total")
    $script:DiskWriteCounter = New-Object System.Diagnostics.PerformanceCounter("PhysicalDisk", "Disk Write Bytes/sec", "_Total")
    [void]$script:DiskReadCounter.NextValue()
    [void]$script:DiskWriteCounter.NextValue()
    $script:DiskIoCountersReady = $true
} catch {
    $script:DiskIoCountersReady = $false
}

# ------ Event Paint Panel Memory

# =====================================================================
# FUNGSI GAMBAR (dideklarasikan SETELAH panel dibuat, SEBELUM Add_Paint)
# =====================================================================
function Draw-MemGraph {
    param($g, [int]$w, [int]$h)
    $T = [double]$script:MemGraphSeconds
    $span = $w - 1
    $purple = [System.Drawing.Color]::FromArgb(139, 18, 174)
    $gridPen   = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(228, 208, 236), 1)
    $linePen   = New-Object System.Drawing.Pen($purple, 1.6)
    $borderPen = New-Object System.Drawing.Pen($purple, 1)
    $fillBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(75, 139, 18, 174))
    $textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(120, 70, 100))
    $font      = New-Object System.Drawing.Font("Segoe UI", 7.5)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([System.Drawing.Color]::FromArgb(250, 243, 252))
        foreach ($f in @(0.25, 0.5, 0.75)) {
            $y = ($h - 1) - ($f * ($h - 1))
            $g.DrawLine($gridPen, [single]0, [single]$y, [single]$span, [single]$y)
        }
        for ($j = 1; $j -lt 10; $j++) {
            $x = $span - (($j / 10.0) * $span)
            $g.DrawLine($gridPen, [single]$x, [single]0, [single]$x, [single]($h - 1))
        }
        $count = $script:MemHistory.Count
        if ($count -ge 2) {
            $tNow = $script:MemTimes[$count - 1]
            $startIdx = 0
            $use = $count
            $oldestTime = $script:MemTimes[$startIdx]
            $actualSpan = $tNow - $oldestTime
            if ($actualSpan -lt $T -and $actualSpan -gt 0) { $effectiveT = $actualSpan } else { $effectiveT = $T }
            $pts = New-Object 'System.Drawing.PointF[]' $use
            for ($k = 0; $k -lt $use; $k++) {
                $idx = $startIdx + $k
                $age = $tNow - $script:MemTimes[$idx]
                $x = $span - (($age / $effectiveT) * $span)
                if ($x -lt 0) { $x = 0 }
                $y = ($h - 1) - (($script:MemHistory[$idx] / 100.0) * ($h - 1))
                $pts[$k] = New-Object System.Drawing.PointF([single]$x, [single]$y)
            }
            $poly = New-Object 'System.Drawing.PointF[]' ($use + 2)
            $poly[0] = New-Object System.Drawing.PointF($pts[0].X, [single]($h - 1))
            for ($k = 0; $k -lt $use; $k++) { $poly[$k + 1] = $pts[$k] }
            $poly[$use + 1] = New-Object System.Drawing.PointF($pts[$use - 1].X, [single]($h - 1))
            $g.FillPolygon($fillBrush, $poly)
            $g.DrawLines($linePen, $pts)
        }
        $g.DrawString("Penggunaan memori", $font, $textBrush, [single]3, [single]2)
        $totalText = ("{0:N1} GB" -f ($script:MemTotalBytes / 1GB))
        $szTotal = $g.MeasureString($totalText, $font)
        $g.DrawString($totalText, $font, $textBrush, [single]($w - $szTotal.Width - 3), [single]2)
        $g.DrawString("$($script:MemGraphSeconds) detik", $font, $textBrush, [single]3, [single]($h - 15))
        $szZero = $g.MeasureString("0", $font)
        $g.DrawString("0", $font, $textBrush, [single]($w - $szZero.Width - 3), [single]($h - 15))
        $g.DrawRectangle($borderPen, 0, 0, ($w - 1), ($h - 1))
    } finally {
        $gridPen.Dispose(); $linePen.Dispose(); $borderPen.Dispose()
        $fillBrush.Dispose(); $textBrush.Dispose(); $font.Dispose()
    }
}

function Draw-GenericGraph {
    param($g, [int]$w, [int]$h, [System.Collections.Generic.List[double][]]$Series, [double[]]$Times, [System.Drawing.Color[]]$Colors, [double]$MaxValue, [string]$UnitLabel)
    $T = [double]$script:MemGraphSeconds
    $span = $w - 1
    $gridPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(225, 225, 230), 1)
    $font = New-Object System.Drawing.Font("Segoe UI", 7.5)
    $textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(110, 110, 115))
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([System.Drawing.Color]::FromArgb(250, 250, 252))
        foreach ($f in @(0.25, 0.5, 0.75)) {
            $y = ($h - 1) - ($f * ($h - 1))
            $g.DrawLine($gridPen, [single]0, [single]$y, [single]$span, [single]$y)
        }
        for ($j = 1; $j -lt 10; $j++) {
            $x = $span - (($j / 10.0) * $span)
            $g.DrawLine($gridPen, [single]$x, [single]0, [single]$x, [single]($h - 1))
        }
        $count = $Times.Count
        if ($count -ge 2) {
            $tNow = $Times[$count - 1]
            $startIdx = 0
            $use = $count
            $oldestTime = $Times[$startIdx]
            $actualSpan = $tNow - $oldestTime
            if ($actualSpan -lt $T -and $actualSpan -gt 0) { $effectiveT = $actualSpan } else { $effectiveT = $T }
            for ($s = 0; $s -lt $Series.Count; $s++) {
                $hist = $Series[$s]
                $pts = New-Object 'System.Drawing.PointF[]' $use
                for ($k = 0; $k -lt $use; $k++) {
                    $idx = $startIdx + $k
                    $age = $tNow - $Times[$idx]
                    $x = $span - (($age / $effectiveT) * $span)
                    if ($x -lt 0) { $x = 0 }
                    $val = [Math]::Min($hist[$idx], $MaxValue)
                    $y = ($h - 1) - (($val / $MaxValue) * ($h - 1))
                    $pts[$k] = New-Object System.Drawing.PointF([single]$x, [single]$y)
                }
                $linePen = New-Object System.Drawing.Pen($Colors[$s], 1.6)
                $g.DrawLines($linePen, $pts)
                $linePen.Dispose()
            }
        }
        $g.DrawString($UnitLabel, $font, $textBrush, [single]3, [single]2)
        $g.DrawString("$($script:MemGraphSeconds) detik", $font, $textBrush, [single]3, [single]($h - 15))
        $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(200, 200, 205), 1)
        $g.DrawRectangle($borderPen, 0, 0, ($w - 1), ($h - 1))
        $borderPen.Dispose()
    } finally {
        $gridPen.Dispose(); $font.Dispose(); $textBrush.Dispose()
    }
}

# =====================================================================
# SEKARANG panggil Add_Paint (fungsi gambar sudah terdefinisi di atas)
# =====================================================================
$pnlMemChart.Add_Paint({
    param($eventSender, $e)
    try { Draw-MemGraph -g $e.Graphics -w $pnlMemChart.ClientSize.Width -h $pnlMemChart.ClientSize.Height } catch {}
})

$pnlCpuChart.Add_Paint({
    param($eventSender, $e)
    try {
        Draw-GenericGraph -g $e.Graphics -w $pnlCpuChart.ClientSize.Width -h $pnlCpuChart.ClientSize.Height `
            -Series (,$script:CpuGraphHistory) -Times $script:CpuGraphTimes.ToArray() `
            -Colors @([System.Drawing.Color]::FromArgb(0, 110, 200)) -MaxValue 100 -UnitLabel "CPU Total"
    } catch {}
})

$pnlDiskIoChart.Add_Paint({
    param($eventSender, $e)
    try {
        $maxVal = 1.0
        foreach ($v in $script:DiskReadHistory)  { if ($v -gt $maxVal) { $maxVal = $v } }
        foreach ($v in $script:DiskWriteHistory) { if ($v -gt $maxVal) { $maxVal = $v } }
        if ($maxVal -lt 1MB) { $maxVal = 1MB }
        Draw-GenericGraph -g $e.Graphics -w $pnlDiskIoChart.ClientSize.Width -h $pnlDiskIoChart.ClientSize.Height `
            -Series ($script:DiskReadHistory, $script:DiskWriteHistory) -Times $script:DiskIoTimes.ToArray() `
            -Colors @([System.Drawing.Color]::FromArgb(0, 150, 90), [System.Drawing.Color]::FromArgb(205, 95, 0)) `
            -MaxValue $maxVal -UnitLabel "Read (hijau) / Write (oranye)"
    } catch {}
})

# =====================================================================
# FUNGSI UPDATE (mengambil data ke panel)
# =====================================================================

# =========================================================================
# === PATCH REGISTRY SAVE START ===
# Muat pengaturan Tampilan & Menu Tray dari Registry
# =========================================================================
$script:savedGraphSpeedMs = [int](Get-SavedSetting -Name "GraphSpeedMs" -Default 1000)
$script:savedGraphSeconds = [int](Get-SavedSetting -Name "GraphSeconds" -Default 10)
$script:savedShowMemGraph = [int](Get-SavedSetting -Name "ShowMemGraph" -Default 1) -ne 0
$script:savedShowCpuGraph = [int](Get-SavedSetting -Name "ShowCpuGraph" -Default 1) -ne 0
$script:savedShowDiskGraph = [int](Get-SavedSetting -Name "ShowDiskGraph" -Default 1) -ne 0
$script:savedShowTrayMem = [int](Get-SavedSetting -Name "ShowTrayMem" -Default 0) -ne 0

# Terapkan ke Menu Tampilan
$menuItemMemGraph.Checked = $script:savedShowMemGraph
$menuItemCpuGraph.Checked = $script:savedShowCpuGraph
$menuItemDiskIoGraph.Checked = $script:savedShowDiskGraph
if ($script:trayItemMemToggle) { $script:trayItemMemToggle.Checked = $script:savedShowTrayMem }

# Terapkan ke ComboBox Grafik
$validSpeeds = @(100, 200, 300, 400, 500, 1000, 3000)
$speedMap = @{ 100="0,1 detik"; 200="0,2 detik"; 300="0,3 detik"; 400="0,4 detik"; 500="0,5 detik"; 1000="1 detik"; 3000="3 detik" }
if ($validSpeeds -contains $script:savedGraphSpeedMs) {
    $cmbMemSpeed.SelectedItem = $speedMap[$script:savedGraphSpeedMs]
} else {
    $cmbMemSpeed.SelectedIndex = 1
}

# Pastikan Timer langsung memakai interval yang benar saat start
if ($memGraphTimer) {
    $memGraphTimer.Interval = Get-GraphSpeedMs
}

# Update Label Keterangan
try {
    if ($lblMemCaption -and $cmbMemSpeed.SelectedItem) {
        $lblMemCaption.Text = "Update tiap $($cmbMemSpeed.SelectedItem.ToString())."
    }
} catch {}

$validSeconds = @(10, 20, 30)
$secMap = @{ 10="10 detik"; 20="20 detik"; 30="30 detik" }
if ($validSeconds -contains $script:savedGraphSeconds) {
    $cmbMemPhase.SelectedItem = $secMap[$script:savedGraphSeconds]
} else {
    $cmbMemPhase.SelectedIndex = 0
}
# Pastikan $script:MemGraphSeconds terisi dengan benar saat start
$script:MemGraphSeconds = [int]($cmbMemPhase.SelectedItem.ToString() -replace '[^0-9]', '')
# === PATCH REGISTRY SAVE END ===
function Update-GraphSidebarSize {
    $anyVisible = $menuItemMemGraph.Checked -or $menuItemCpuGraph.Checked -or $menuItemDiskIoGraph.Checked
    $targetClientWidth = $script:BaseClientWidthNoGraph
    $targetClientHeight = $script:BaseClientHeightNoGraph
    if ($anyVisible) {
        $targetClientWidth = $script:FormWidthWithGraph - ($script:FormWidthNoGraph - $script:BaseClientWidthNoGraph)
        if ($menuItemCpuGraph.Checked -or $menuItemDiskIoGraph.Checked) {
            $lowestY = $script:CpuPanelY
            if ($menuItemDiskIoGraph.Checked) { $lowestY = $script:DiskIoPanelY }
            $targetClientHeight = [Math]::Max($script:BaseClientHeightNoGraph, $lowestY + $script:CompactPanelH + 20)
        } else {
            $targetClientHeight = [Math]::Max($script:BaseClientHeightNoGraph, $script:MemPanelTopY + $script:MemPanelH + 20)
        }
    }
    $nonClientHeight = $form.Height - $form.ClientSize.Height
    $maxClientHeight = ([System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea.Height - $nonClientHeight - 20)
    if ($targetClientHeight -gt $maxClientHeight) { $targetClientHeight = $maxClientHeight }
    $form.ClientSize = New-Object System.Drawing.Size($targetClientWidth, $targetClientHeight)
    $pnlMem.Visible = $menuItemMemGraph.Checked
    $pnlCpu.Visible = $menuItemCpuGraph.Checked
    $pnlDiskIo.Visible = $menuItemDiskIoGraph.Checked
    $pnlGraphControls.Visible = $anyVisible
}

function Update-MemGraph {
    if ($null -eq $pnlMemChart -or $null -eq $lblMemValue) { return }
    $info = [Win32Api]::GetMemoryInfo()
    $pct = [double]$info[0]
    $script:MemTotalBytes = [double]$info[1]
    $script:MemUsedBytes  = [double]$info[2]
    $tNow = $script:MemClock.Elapsed.TotalSeconds
    [void]$script:MemHistory.Add($pct)
    [void]$script:MemTimes.Add($tNow)
    while ($script:MemTimes.Count -gt 0 -and ($tNow - $script:MemTimes[0]) -gt 60) {
        $script:MemHistory.RemoveAt(0)
        $script:MemTimes.RemoveAt(0)
    }
    if (-not $menuItemMemGraph.Checked -or -not $form.Visible) { return }
    $usedGB  = $script:MemUsedBytes / 1GB
    $totalGB = $script:MemTotalBytes / 1GB
    $availGB = $totalGB - $usedGB
    $lblMemValue.Text = ("{0:N1} GB / {1:N1} GB ({2:N0}%)" -f $usedGB, $totalGB, $pct)
    $lblMemStats.Text = ("Dipakai  : {0,6:N1} GB`nTersedia : {1,6:N1} GB`nTotal    : {2,6:N1} GB`nBeban    : {3,5:N0} %" -f $usedGB, $availGB, $totalGB, $pct)
    $pnlMemChart.Invalidate()
}

function Get-CpuPercentNow {
    $raw = [Win32Api]::GetRawCpuTimes()
    $idleVal   = [uint64]$raw[0]
    $kernelVal = [uint64]$raw[1]
    $userVal   = [uint64]$raw[2]
    if ($null -eq $script:PrevCpuIdle) {
        $script:PrevCpuIdle = $idleVal; $script:PrevCpuKernel = $kernelVal; $script:PrevCpuUser = $userVal
        return 0.0
    }
    $idleDiff   = $idleVal - $script:PrevCpuIdle
    $kernelDiff = $kernelVal - $script:PrevCpuKernel
    $userDiff   = $userVal - $script:PrevCpuUser
    $script:PrevCpuIdle = $idleVal; $script:PrevCpuKernel = $kernelVal; $script:PrevCpuUser = $userVal
    $totalDiff = $kernelDiff + $userDiff
    if ($totalDiff -le 0) { return 0.0 }
    $busy = ([double]($totalDiff - $idleDiff) / [double]$totalDiff) * 100.0
    if ($busy -lt 0) { $busy = 0.0 }
    if ($busy -gt 100) { $busy = 100.0 }
    return $busy
}

function Update-CpuGraph {
    if ($null -eq $pnlCpuChart -or $null -eq $lblCpuValue) { return }
    $pct = Get-CpuPercentNow
    $tNow = $script:MemClock.Elapsed.TotalSeconds
    [void]$script:CpuGraphHistory.Add($pct)
    [void]$script:CpuGraphTimes.Add($tNow)
    while ($script:CpuGraphTimes.Count -gt 0 -and ($tNow - $script:CpuGraphTimes[0]) -gt 60) {
        $script:CpuGraphHistory.RemoveAt(0)
        $script:CpuGraphTimes.RemoveAt(0)
    }
    if (-not $menuItemCpuGraph.Checked -or -not $form.Visible) { return }
    $lblCpuValue.Text = "{0:N0} %" -f $pct
    $pnlCpuChart.Invalidate()
}

function Update-DiskIoGraph {
    if ($null -eq $pnlDiskIoChart -or $null -eq $lblDiskIoValue) { return }
    if (-not $script:DiskIoCountersReady) { return }
    $readBps = [double]$script:DiskReadCounter.NextValue()
    $writeBps = [double]$script:DiskWriteCounter.NextValue()
    $tNow = $script:MemClock.Elapsed.TotalSeconds
    [void]$script:DiskReadHistory.Add($readBps)
    [void]$script:DiskWriteHistory.Add($writeBps)
    [void]$script:DiskIoTimes.Add($tNow)
    while ($script:DiskIoTimes.Count -gt 0 -and ($tNow - $script:DiskIoTimes[0]) -gt 60) {
        $script:DiskReadHistory.RemoveAt(0)
        $script:DiskWriteHistory.RemoveAt(0)
        $script:DiskIoTimes.RemoveAt(0)
    }
    if (-not $menuItemDiskIoGraph.Checked -or -not $form.Visible) { return }
    $lblDiskIoValue.Text = "R: {0:N1} MB/s   W: {1:N1} MB/s" -f ($readBps / 1MB), ($writeBps / 1MB)
    $pnlDiskIoChart.Invalidate()
}

# =====================================================================
# FUNGSI PENDUKUNG MONITOR SISTEM
# =====================================================================
$script:PrevCpuSamples   = @{}
$script:PrevSampleTime   = Get-Date
$script:ConsecutiveHigh  = 0
$script:ConsecutiveNormal = 0
$script:LastAlertTime    = [DateTime]::MinValue
$script:SuspectPid       = $null
$script:SuspectNotifyCounts = @{}
$script:CriticalSystemNames = @("MemCompression", "Memory Compression", "System", "Secure System", "Registry", "Idle", "csrss", "wininit", "winlogon", "services", "lsass", "smss")
$script:SuspectName      = $null
$script:SuspectIsBrowserTab = $false
$script:BrowserExeNames        = @("chrome", "msedge", "firefox")
$script:ExcludedProcessPids  = New-Object 'System.Collections.Generic.HashSet[int]'
$script:ExcludedProcessInfo  = @{}
$script:AutoKillExemptPids = New-Object 'System.Collections.Generic.HashSet[int]'
$script:AutoKillExemptInfo = @{}

function Update-ExcludedProcessPids {
    if ($script:ExcludedProcessPids.Count -eq 0 -and $script:AutoKillExemptPids.Count -eq 0) { return }
    $stillAlive = @{}
    foreach ($p in (Get-Process -ErrorAction SilentlyContinue)) { $stillAlive[$p.Id] = $true }
    $toRemove = @($script:ExcludedProcessPids | Where-Object { -not $stillAlive.ContainsKey($_) })
    foreach ($deadPid in $toRemove) {
        [void]$script:ExcludedProcessPids.Remove($deadPid)
        $script:ExcludedProcessInfo.Remove($deadPid)
    }
    $toRemoveExempt = @($script:AutoKillExemptPids | Where-Object { -not $stillAlive.ContainsKey($_) })
    foreach ($deadPid in $toRemoveExempt) {
        [void]$script:AutoKillExemptPids.Remove($deadPid)
        $script:AutoKillExemptInfo.Remove($deadPid)
    }
}

$script:WarningEvents = New-Object System.Collections.ArrayList
$script:WarningStatsDir     = Join-Path $env:LOCALAPPDATA "ProcessRAMKiller\WarningStats"
$script:WarningStatsCsvPath = Join-Path $script:WarningStatsDir "warning_events.csv"
function Initialize-WarningStatsStorage {
    try {
        if (-not (Test-Path $script:WarningStatsDir)) { New-Item -Path $script:WarningStatsDir -ItemType Directory -Force | Out-Null }
        if (-not (Test-Path $script:WarningStatsCsvPath)) {
            "Timestamp,Type" | Set-Content -Path $script:WarningStatsCsvPath -Encoding UTF8
        }
    } catch {}
}
Initialize-WarningStatsStorage

function Add-WarningEvent {
    param([string]$Type, [string]$Message = "")
    
    # Path registry khusus untuk Statistik
    $statsPath = "HKCU:\Software\ProcessRAMKiller\Stats"
    if (-not (Test-Path $statsPath)) {
        New-Item -Path $statsPath -Force | Out-Null
    }
    
    # Baca nilai lama, tambah 1
    $currentCount = 0
    try {
        $val = Get-ItemProperty -Path $statsPath -Name $Type -ErrorAction Stop
        if ($null -ne $val.$Type) { $currentCount = [int]$val.$Type }
    } catch {}
    
    $newCount = $currentCount + 1
    
    # Simpan kembali ke Registry
    try {
        Set-ItemProperty -Path $statsPath -Name $Type -Value $newCount -ErrorAction Stop
    } catch {}
    
    # (Opsional) Tetap catat log ke CSV untuk keperluan history (tapi tidak dibaca oleh Statistik)
    $dir = Split-Path $script:WarningStatsCsvPath -Parent
    if (-not (Test-Path $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
    if (-not (Test-Path $script:WarningStatsCsvPath)) {
        "Timestamp,Type" | Set-Content -Path $script:WarningStatsCsvPath -Encoding UTF8
    }
    $now = Get-Date
    try {
        Add-Content -Path $script:WarningStatsCsvPath -Value "$($now.ToString('yyyy-MM-dd HH:mm:ss')),$Type" -Encoding UTF8 -ErrorAction Stop
    } catch {}
}

function Set-BannerState {
    param([string]$State, [string]$Text)
    if ($State -eq 'warning') {
        $pnlBanner.BackColor = [System.Drawing.Color]::FromArgb(255, 210, 210)
        $lblBanner.ForeColor = [System.Drawing.Color]::DarkRed
        $lblBanner.Text = "$([char]0x26A0) $Text"
    } else {
        $pnlBanner.BackColor = [System.Drawing.Color]::FromArgb(220, 245, 220)
        $lblBanner.ForeColor = [System.Drawing.Color]::DarkGreen
        $lblBanner.Text = $Text
    }
}

function Test-IsBrowserTabProcess {
    param([int]$ProcessId, [string]$ProcessName)
    if ($script:BrowserExeNames -notcontains $ProcessName) { return $false }
    try { $wmiProc = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction Stop } catch { return $false }
    if (-not $wmiProc -or -not $wmiProc.CommandLine) { return $false }
    $cmd = $wmiProc.CommandLine
    if ($ProcessName -eq 'firefox') { return [bool]($cmd -match '-contentproc') }
    else { return [bool](($cmd -match '--type=renderer') -and ($cmd -notmatch '--extension-process')) }
}

function Invoke-SystemMonitorCheck {
    if (-not $chkMonitorActive.Checked) { return }
    $elapsedMs = $script:LastTickStopwatch.ElapsedMilliseconds
    $script:LastTickStopwatch.Restart()
    $expectedMs = $monitorTimer.Interval
    $driftMs = [math]::Max(0, $elapsedMs - $expectedMs)
    $cpuTotal = 0.0
    try { $cpuTotal = [double](Get-CpuPercentNow) } catch { $cpuTotal = 0.0 }
    $memPercentFree = 100.0
    $memPercentUsed = 0.0
    try {
        $memInfo = [Win32Api]::GetMemoryInfo()
        $memPercentUsed = [double]$memInfo[0]
        $memPercentFree = [math]::Round(100.0 - $memPercentUsed, 1)
    } catch { $memPercentFree = 100.0; $memPercentUsed = 0.0 }
    $now = Get-Date
    $elapsedSecTotal = ($now - $script:PrevSampleTime).TotalSeconds
    if ($elapsedSecTotal -le 0) { $elapsedSecTotal = 1 }
    $coreCount = [Environment]::ProcessorCount
    Update-ExcludedProcessPids
    $currentProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 0 -and $_.Id -ne $script:MyPid -and -not $script:ExcludedProcessPids.Contains($_.Id) }
    $cpuRanked = @()
    foreach ($p in $currentProcs) {
        if ($null -eq $p.CPU) { continue }
        if ($script:CriticalSystemNames -contains $p.ProcessName) {
            $script:PrevCpuSamples[$p.Id] = $p.CPU
            continue
        }
        $prevCpu = $script:PrevCpuSamples[$p.Id]
        if ($null -ne $prevCpu) {
            $deltaSec = $p.CPU - $prevCpu
            if ($deltaSec -lt 0) { $deltaSec = 0 }
            $pctCpu = [math]::Round(($deltaSec / $elapsedSecTotal / $coreCount) * 100, 1)
            $cpuRanked += [PSCustomObject]@{ Id = $p.Id; Name = $p.ProcessName; PctCpu = $pctCpu; RamMb = [math]::Round($p.WorkingSet64 / 1MB, 1) }
        }
        $script:PrevCpuSamples[$p.Id] = $p.CPU
    }
    if ($script:PrevCpuSamples.Count -gt 0) {
        $aliveIds = @{}
        foreach ($p in $currentProcs) { $aliveIds[$p.Id] = $true }
        $deadKeys = @($script:PrevCpuSamples.Keys | Where-Object { -not $aliveIds.ContainsKey($_) })
        foreach ($dk in $deadKeys) { [void]$script:PrevCpuSamples.Remove($dk) }
    }
    $script:PrevSampleTime = $now
    $topCpuProc = $cpuRanked | Sort-Object PctCpu -Descending | Select-Object -First 1
    $topRamProc = $currentProcs | Where-Object { $script:CriticalSystemNames -notcontains $_.ProcessName } | Sort-Object WorkingSet64 -Descending | Select-Object -First 1
    if (-not $topRamProc) { $topRamProc = $currentProcs | Sort-Object WorkingSet64 -Descending | Select-Object -First 1 }
    $isHighCpu   = $cpuTotal -ge [double]$numThreshCpu.Value
    $isLowMem    = $memPercentFree -le [double]$numThreshMem.Value
    $isUiLagging = $driftMs -ge [double]$numThreshDrift.Value
    $cpuWarn = $cpuTotal -ge ([double]$numThreshCpu.Value * 0.8)
    Set-MeterFill -Meter $script:MeterCpu -PercentValue $cpuTotal -ValueText ("{0:N1} %" -f $cpuTotal) -IsBreached $isHighCpu -IsWarning $cpuWarn
    $memWarnFreeCutoff = [double]$numThreshMem.Value * 1.5
    $memWarn = $memPercentFree -le $memWarnFreeCutoff
    Set-MeterFill -Meter $script:MeterRam -PercentValue $memPercentUsed -ValueText ("{0:N1} %" -f $memPercentUsed) -IsBreached $isLowMem -IsWarning $memWarn
    $lagPercent = ($driftMs / ([double]$numThreshDrift.Value * 1.5)) * 100
    $lagWarn = $driftMs -ge ([double]$numThreshDrift.Value * 0.8)
    Set-MeterFill -Meter $script:MeterLag -PercentValue $lagPercent -ValueText ("{0} ms" -f [int]$driftMs) -IsBreached $isUiLagging -IsWarning $lagWarn
    if ($isHighCpu -or $isLowMem -or $isUiLagging) {
        $script:ConsecutiveHigh++
        $script:ConsecutiveNormal = 0
    } else {
        $script:ConsecutiveNormal++
        if ($script:ConsecutiveNormal -ge 2) {
            $script:ConsecutiveHigh = 0
            Set-BannerState -State 'normal' -Text "Monitoring sistem: Normal"
            $script:SuspectNotifyCounts.Clear()
            Reset-SuspectPanel
        }
    }
    $cooldownOk = ($now - $script:LastAlertTime).TotalSeconds -ge 20
    $autoKillThresh = [int](Get-SavedSetting -Name "AutoKillThreshold" -Default 3)
    $requiredConsec = $autoKillThresh
    if ($script:ConsecutiveHigh -ge $requiredConsec -and $cooldownOk) {
        if ($isHighCpu)   { Add-WarningEvent -Type "CPU" -Message "Penggunaan CPU total tinggi ($cpuTotal%)." }
        if ($isLowMem)    { Add-WarningEvent -Type "RAM" -Message "RAM bebas tinggal $memPercentFree%." }
        if ($isUiLagging) { Add-WarningEvent -Type "Lag" -Message "UI lag $([int]$driftMs) ms." }
        if ($isHighCpu -and $topCpuProc -and $topCpuProc.PctCpu -gt 5) {
            $suspect = $topCpuProc
            $reason = "CPU tinggi ($cpuTotal % total)"
        } elseif ($isLowMem) {
            $suspect = [PSCustomObject]@{ Id = $topRamProc.Id; Name = $topRamProc.ProcessName; PctCpu = 0; RamMb = [math]::Round($topRamProc.WorkingSet64 / 1MB, 1) }
            $reason = "RAM bebas tinggal $memPercentFree %"
        } elseif ($topCpuProc) {
            $suspect = $topCpuProc
            $reason = "UI lag $([int]$driftMs) ms (indikasi antrian CPU)"
        } else {
            $suspect = $null
            $reason = "Sistem terasa berat"
        }
        if ($suspect) {
            $script:SuspectPid = $suspect.Id
            $script:SuspectName = $suspect.Name
            $script:SuspectIsBrowserTab = Test-IsBrowserTabProcess -ProcessId $suspect.Id -ProcessName $suspect.Name
            $msg = "PC terasa berat! Tersangka: {0} (PID {1}) - CPU {2}%, RAM {3} MB. Sebab: {4}" -f $suspect.Name, $suspect.Id, $suspect.PctCpu, $suspect.RamMb, $reason
            Set-BannerState -State 'warning' -Text $msg
            $lblSuspect.Text = "Tersangka saat ini: $($suspect.Name) (PID $($suspect.Id)) - CPU $($suspect.PctCpu)%, RAM $($suspect.RamMb) MB."
            $lblSuspect.ForeColor = [System.Drawing.Color]::DarkRed
            $btnKillSuspect.Enabled = $true
            $btnExcludeSuspect.Enabled = $true
            $btnExcludeSuspect.Text = "Kecualikan Proses PID $($suspect.Id)"
            $btnOpenSuspect.Enabled = $true
            $btnOpenSuspect.Text = "Buka Proses Tersangka (PID $($suspect.Id))"
            $reasonTag = "CPU"
            if ($reason -like "RAM*") { $reasonTag = "RAM" }
            elseif ($reason -like "UI lag*") { $reasonTag = "LAG" }
            $logLine = "[{0}] [{1}] {2}" -f (Get-Date -Format "HH:mm:ss"), $reasonTag, $msg
            $lstAlertLog.Items.Insert(0, $logLine)
            try { [System.Media.SystemSounds]::Exclamation.Play() } catch {}

            $notifKey = [int]$suspect.Id
            $notifCount = 1
            if ($script:SuspectNotifyCounts.ContainsKey($notifKey)) { $notifCount = [int]$script:SuspectNotifyCounts[$notifKey] + 1 }
            $script:SuspectNotifyCounts[$notifKey] = $notifCount
            if ($script:notifyIcon) {
                if ($chkAutoKillSuspect.Checked) {
                    $script:notifyIcon.BalloonTipTitle = "PC Terasa Berat ($notifCount/$autoKillThresh)"
                } else {
                    $script:notifyIcon.BalloonTipTitle = "PC Terasa Berat (ke-$notifCount)"
                }
                $script:notifyIcon.BalloonTipText = $msg
                $script:notifyIcon.ShowBalloonTip(5000)
            }
            if ($chkAutoKillSuspect.Checked -and $notifCount -ge $autoKillThresh) {
                if ($script:SuspectIsBrowserTab -and -not $script:AutoKillExemptPids.Contains($notifKey)) {
                    try {
                        Stop-Process -Id $notifKey -Force -ErrorAction Stop
                        Add-WarningEvent -Type "Autokill" -Message "$($suspect.Name) (PID $notifKey) dihentikan otomatis setelah $notifCount notifikasi."
                        $script:SuspectNotifyCounts.Remove($notifKey)
                        $killMsg = "Autokill: tab browser $($suspect.Name) (PID $notifKey) dihentikan otomatis setelah $notifCount notifikasi."
                        $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [AUTOKILL] $killMsg")
                        Set-BannerState -State 'normal' -Text "Autokill: $($suspect.Name) (PID $notifKey) dihentikan otomatis."
                        if ($script:notifyIcon) {
                            $script:notifyIcon.BalloonTipTitle = "Autokill"
                            $script:notifyIcon.BalloonTipText = $killMsg
                            $script:notifyIcon.ShowBalloonTip(5000)
                        }
                    } catch {
                        $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [AUTOKILL] Gagal menghentikan PID ${notifKey}: $($_.Exception.Message)")
                    }
                } else {
                    $script:SuspectNotifyCounts.Remove($notifKey)
                    $skipReason = "bukan proses tab browser"
                    if ($script:AutoKillExemptPids.Contains($notifKey)) { $skipReason = "ada di daftar 'Bebas autokill'" }
                    $lstAlertLog.Items.Insert(0, "[$(Get-Date -Format 'HH:mm:ss')] [AUTOKILL] Dilewati untuk $($suspect.Name) (PID ${notifKey}): $skipReason. Counter notifikasi direset.")
                }
            }
        }
        $script:LastAlertTime = $now
        $script:ConsecutiveHigh = 0
    }
}

$script:LastTickStopwatch = [System.Diagnostics.Stopwatch]::StartNew()

# =====================================================================
# TIMER
# =====================================================================
$monitorTimer = New-Object System.Windows.Forms.Timer
$monitorTimer.Interval = 3000
$monitorTimer.Add_Tick({ Invoke-SystemMonitorCheck })

$diskTimer = New-Object System.Windows.Forms.Timer
$diskTimer.Interval = 15000
$diskTimer.Add_Tick({ Invoke-DiskCheck })

# ------ Timer grafik Memory/CPU/Disk Read-Write: ini yang sebelumnya HILANG
# ------ (dipanggil $memGraphTimer.Start() di Add_Shown tanpa pernah dibuat),
# ------ yang menyebabkan error "cannot call a method on a null-valued
# ------ expression" saat start dan membuat ketiga grafik tidak pernah
# ------ di-refresh secara berkala (cuma sekali gambar lalu diam).
# ------ Interval awal mengikuti pilihan combo "Kecepatan".
$memGraphTimer = New-Object System.Windows.Forms.Timer
$memGraphTimer.Interval = Get-GraphSpeedMs
$memGraphTimer.Add_Tick({
    Update-MemGraph
    Update-CpuGraph
    Update-DiskIoGraph
})

# =====================================================================
# STARTUP: Timer penutup splash + scan awal
# =====================================================================
$splashKillerTimer = New-Object System.Windows.Forms.Timer
$splashKillerTimer.Interval = 1500
$splashKillerTimer.Add_Tick({
    $splashKillerTimer.Stop()
    $splashKillerTimer.Dispose()
    try {
        if ($null -ne $splashForm -and -not $splashForm.IsDisposed) {
            $splashForm.Close()
            $splashForm.Dispose()
        }
    } catch {}
    $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
    $form.Show()
    $form.Activate()
    $form.BringToFront()
})


# =========================================================================
# === PATCH NOTIFYICON START ===
# Membuat objek System.Windows.Forms.NotifyIcon yang sebelumnya HILANG.
# =========================================================================

if ($null -eq $script:AppIcon) {
    $script:AppIcon = [System.Drawing.SystemIcons]::Application
}

$script:ForceExit = $false

$script:notifyIcon = New-Object System.Windows.Forms.NotifyIcon
try {
    $script:notifyIcon.Icon = $script:AppIcon
} catch {
    $script:notifyIcon.Icon = [System.Drawing.SystemIcons]::Application
}
$script:notifyIcon.Text = "Process RAM Killer - monitoring aktif"
$script:notifyIcon.Visible = $true
# (ShowIcon dihapus: tidak valid untuk NotifyIcon)

$script:trayMenu = New-Object System.Windows.Forms.ContextMenuStrip

$trayItemOpen = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemOpen.Text = "Buka Process RAM Killer"
$trayItemOpen.Add_Click({
    try {
        $form.Show()
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
        $form.Activate()
        $form.BringToFront()
    } catch {}
})
[void]$script:trayMenu.Items.Add($trayItemOpen)

$trayItemHide = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemHide.Text = "Sembunyikan ke Tray"
$trayItemHide.Add_Click({ try { $form.Hide() } catch {} })
[void]$script:trayMenu.Items.Add($trayItemHide)

[void]$script:trayMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$trayItemMemToggle = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemMemToggle.Text = "Grafik Memory Realtime di Tray"
$trayItemMemToggle.CheckOnClick = $true
$trayItemMemToggle.Checked = $false

# Sinkronisasi Menu Tray dengan Menu Tampilan
$trayItemMemToggle.Add_CheckedChanged({
    try {
        if ($script:menuItemTaskbarMemIcon) {
            $script:menuItemTaskbarMemIcon.Checked = $trayItemMemToggle.Checked
        }
    } catch {}
})

# === PATCH TRAY GRAPH SAVE FIX ===
# Simpan status centang langsung ke registry saat diklik
$trayItemMemToggle.Add_CheckedChanged({
    try { Save-Setting -Name "ShowTrayMem" -Value ([int]$trayItemMemToggle.Checked) } catch {}
})
# =================================

[void]$script:trayMenu.Items.Add($trayItemMemToggle)

[void]$script:trayMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))

$trayItemMonitor = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemMonitor.Text = "Aktifkan Monitoring Otomatis"
$trayItemMonitor.CheckOnClick = $true
[void]$script:trayMenu.Items.Add($trayItemMonitor)

$trayItemAutoKill = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemAutoKill.Text = "Aktifkan Autokill Tersangka Tab"
$trayItemAutoKill.CheckOnClick = $true
[void]$script:trayMenu.Items.Add($trayItemAutoKill)
$script:trayItemAutoKill.Add_CheckedChanged({
    try {
        if ($null -ne $chkAutoKillSuspect) { $chkAutoKillSuspect.Checked = $script:trayItemAutoKill.Checked }
    } catch {}
})

[void]$script:trayMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
$trayItemUptime = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemUptime.Text = "Lama berjalan: 0 detik"
$trayItemUptime.Enabled = $false
[void]$script:trayMenu.Items.Add($trayItemUptime)

$trayItemExit = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemExit.Text = "Keluar"
$trayItemExit.Add_Click({
    $script:ForceExit = $true
    try {
        if ($null -ne $script:notifyIcon) {
            $script:notifyIcon.Visible = $false
            $script:notifyIcon.Dispose()
        }
    } catch {}
    try { [System.Windows.Forms.Application]::Exit() } catch {}
})
[void]$script:trayMenu.Items.Add($trayItemExit)

$script:notifyIcon.ContextMenuStrip = $script:trayMenu


# =========================================================================
# === PATCH KILL TABS START ===
# Menambahkan fungsi & menu tray untuk membunuh tab browser terberat
# =========================================================================

function Invoke-KillBrowserTabs {
    param(
        [int]$Count = 0, # 0 = semua
        [string]$MenuLabel = ""
    )

    # Ambil semua proses browser
    $browsers = @("chrome.exe", "msedge.exe", "firefox.exe")
    $filter = ($browsers | ForEach-Object { "Name='$_'" }) -join " OR "
    
    try {
        $procs = Get-CimInstance Win32_Process -Filter $filter -ErrorAction Stop
    } catch {
        [System.Windows.Forms.MessageBox]::Show("Gagal membaca proses browser: $($_.Exception.Message)", "Error", "OK", "Error") | Out-Null
        return
    }

    # Filter hanya proses TAB (renderer/contentproc), bukan window utama
    $tabs = @()
    foreach ($p in $procs) {
        if (-not $p.CommandLine) { continue }
        if ($p.ProcessId -eq $script:MyPid) { continue }

        $isTab = $false
        if ($p.Name -in @('chrome.exe', 'msedge.exe')) {
            if ($p.CommandLine -match '--type=renderer' -and $p.CommandLine -notmatch '--extension-process') { $isTab = $true }
        } elseif ($p.Name -eq 'firefox.exe') {
            if ($p.CommandLine -match '-contentproc') { $isTab = $true }
        }

        if ($isTab) {
            $tabs += [PSCustomObject]@{
                Id = $p.ProcessId
                Name = $p.Name
                RamMb = [math]::Round($p.WorkingSetSize / 1MB, 1)
            }
        }
    }

    if ($tabs.Count -eq 0) {
        if ($script:notifyIcon) {
            $script:notifyIcon.BalloonTipTitle = "Kill Tab Browser"
            $script:notifyIcon.BalloonTipText = "Tidak ada tab browser yang sedang berjalan."
            $script:notifyIcon.ShowBalloonTip(3000)
        }
        return
    }

    # Urutkan dari RAM terbesar
    $sortedTabs = $tabs | Sort-Object RamMb -Descending

    # Tentukan target
    if ($Count -gt 0 -and $Count -lt $sortedTabs.Count) {
        $targets = $sortedTabs | Select-Object -First $Count
    } else {
        $targets = $sortedTabs
        $Count = $sortedTabs.Count
    }

    $killedCount = 0
    $freedRam = 0.0

    foreach ($t in $targets) {
        try {
            Stop-Process -Id $t.Id -Force -ErrorAction Stop
            $killedCount++
            $freedRam += $t.RamMb
        } catch {
            # abaikan proses yang sudah mati
        }
    }

    # Notifikasi hasil
    if ($script:notifyIcon) {
        $script:notifyIcon.BalloonTipTitle = "Kill Tab Berhasil"
        $script:notifyIcon.BalloonTipText = "Berhasil membunuh $killedCount tab browser.`nRAM dihemat: $([math]::Round($freedRam, 0)) MB."
        $script:notifyIcon.ShowBalloonTip(4000)
    }

    # Catat ke log UI jika ada
    if ($lstAlertLog) {
        $logMsg = "[$(Get-Date -Format 'HH:mm:ss')] [KILL] Menu Tray: $MenuLabel -> Menutup $killedCount tab browser (RAM: $([math]::Round($freedRam, 0)) MB)."
        try { $lstAlertLog.Items.Insert(0, $logMsg) } catch {}
    }
}

# Tambahkan menu ke $script:trayMenu
$trayItemKillTop = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemKillTop.Text = "Kill Tab Browser Terberat"
$trayItemKillTop.Add_Click({ Invoke-KillBrowserTabs -Count 1 -MenuLabel "Kill Tab Terberat" })
[void]$script:trayMenu.Items.Insert(3, $trayItemKillTop) # Sisipkan sebelum separator

$trayItemKillTop3 = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemKillTop3.Text = "Kill 3 Tab Browser Terberat"
$trayItemKillTop3.Add_Click({ Invoke-KillBrowserTabs -Count 3 -MenuLabel "Kill 3 Tab Terberat" })
[void]$script:trayMenu.Items.Insert(4, $trayItemKillTop3)

$trayItemKillAll = New-Object System.Windows.Forms.ToolStripMenuItem
$trayItemKillAll.Text = "Kill SEMUA Tab Browser"
$trayItemKillAll.Add_Click({ Invoke-KillBrowserTabs -Count 0 -MenuLabel "Kill Semua Tab" })
$trayItemKillAll.ForeColor = [System.Drawing.Color]::IndianRed
[void]$script:trayMenu.Items.Insert(5, $trayItemKillAll)

# Sisipkan separator setelah menu kill
[void]$script:trayMenu.Items.Insert(6, (New-Object System.Windows.Forms.ToolStripSeparator))

# === PATCH KILL TABS END ===


# =========================================================================
# === PATCH TRAY MEM GRAPH START ===
# Menggambar grafik memory langsung ke ikon system tray secara realtime
# =========================================================================

# State untuk riwayat grafik mini di tray (10 sampel terakhir)
$script:TrayGraphHistory = New-Object 'System.Collections.Generic.List[double]'
$script:TrayGraphTimer = New-Object System.Windows.Forms.Timer
$script:TrayGraphTimer.Interval = 1000

function Update-TrayMemoryIcon {
    # Hanya jalan kalau menu dicentang & objek NotifyIcon valid
    if ($null -eq $script:trayItemMemToggle -or -not $script:trayItemMemToggle.Checked) { return }
    if ($null -eq $script:notifyIcon) { return }

    try {
        $info = [Win32Api]::GetMemoryInfo()
        $pct = [double]$info[0]

        # Simpan riwayat max 15 sampel
        [void]$script:TrayGraphHistory.Add($pct)
        while ($script:TrayGraphHistory.Count -gt 15) { $script:TrayGraphHistory.RemoveAt(0) }

        # Buat bitmap 32x32 untuk ikon tray
        $size = 32
        $bmp = New-Object System.Drawing.Bitmap($size, $size)
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        
        try {
            $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
            $g.Clear([System.Drawing.Color]::Transparent)

            # Background lingkaran (warna dinamis sesuai beban)
            $bgColor = [System.Drawing.Color]::FromArgb(255, 90, 10, 120) # Ungu default
            if ($pct -ge 85) { $bgColor = [System.Drawing.Color]::FromArgb(255, 200, 30, 30) } # Merah jika kritis
            elseif ($pct -ge 70) { $bgColor = [System.Drawing.Color]::FromArgb(255, 220, 120, 0) } # Oranye jika warning

            $brush = New-Object System.Drawing.SolidBrush($bgColor)
            $g.FillEllipse($brush, 0, 0, $size, $size)
            $brush.Dispose()

            # Gambar grafik garis
            if ($script:TrayGraphHistory.Count -ge 2) {
                $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::White, 2)
                $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
                
                $points = New-Object 'System.Drawing.PointF[]' $script:TrayGraphHistory.Count
                $stepX = 26.0 / ($script:TrayGraphHistory.Count - 1)

                for ($i = 0; $i -lt $script:TrayGraphHistory.Count; $i++) {
                    $val = $script:TrayGraphHistory[$i]
                    # Y: 28 (bawah) sampai 6 (atas), agar tidak mentok di pinggir
                    $y = 28.0 - (($val / 100.0) * 22.0)
                    $x = 3.0 + ($i * $stepX)
                    $points[$i] = New-Object System.Drawing.PointF([single]$x, [single]$y)
                }
                $g.DrawLines($pen, $points)
                $pen.Dispose()
            }

            # Angka persentase kecil di tengah (opsional, bisa dihilangkan jika terlalu kecil)
            $font = New-Object System.Drawing.Font("Arial", 7, [System.Drawing.FontStyle]::Bold)
            $textBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
            $text = "{0}" -f [int]$pct
            $sz = $g.MeasureString($text, $font)
            $g.DrawString($text, $font, $textBrush, [single]((32 - $sz.Width) / 2), [single]((32 - $sz.Height) / 2))
            $font.Dispose()
            $textBrush.Dispose()

            # Konversi bitmap ke Icon dan pasang ke tray
            $hIcon = $bmp.GetHicon()
            $newIcon = [System.Drawing.Icon]::FromHandle($hIcon)
            
            # Bersihkan ikon lama
            if ($null -ne $script:notifyIcon.Icon) {
                $oldIcon = $script:notifyIcon.Icon
                # Jangan destroy $script:AppIcon karena mungkin dipakai form
                if ($oldIcon -ne $script:AppIcon) { $oldIcon.Dispose() }
            }
            
            $script:notifyIcon.Icon = $newIcon

            # Text tooltip tray update
            $script:notifyIcon.Text = "RAM: {0:N1}% terpakai" -f $pct
        } finally {
            $g.Dispose()
            $bmp.Dispose()
            [Win32Api]::DestroyIcon($hIcon) | Out-Null
        }
    } catch {
        # Abaikan error siklus ikon
    }
}

# Timer untuk update ikon tray tiap detik jika dicentang
$script:TrayGraphTimer.Add_Tick({
    Update-TrayMemoryIcon
})

# Hubungkan centang menu dengan Start/Stop timer


# === PATCH TRAY MEM GRAPH END ===



$script:notifyIcon.Add_DoubleClick({
    try {
        $form.Show()
        $form.WindowState = [System.Windows.Forms.FormWindowState]::Normal
        $form.Activate()
        $form.BringToFront()
    } catch {}
})

$script:trayUptimeTimer = New-Object System.Windows.Forms.Timer
$script:trayUptimeTimer.Interval = 5000
$script:trayUptimeTimer.Add_Tick({
    try {
        $span = (Get-Date) - $script:AppStartTime
        $trayItemUptime.Text = ("Lama berjalan: {0}h {1}m {2}s" -f [int]$span.TotalHours, $span.Minutes, $span.Seconds)
    } catch {}
})
$script:trayUptimeTimer.Start()

try {
    $form.Add_FormClosing({
        param($eventSender, $e)
        if (-not $script:ForceExit) {
            $e.Cancel = $true
            try { $form.Hide() } catch {}
            try {
                $script:notifyIcon.BalloonTipTitle = "Process RAM Killer"
                $script:notifyIcon.BalloonTipText = "Aplikasi tetap berjalan di system tray. Klik 2x ikon untuk membuka, atau klik kanan > Keluar untuk menghentikan."
                $script:notifyIcon.ShowBalloonTip(3000)
            } catch {}
        }
    })
} catch {}

try {
    $form.Add_Resize({
        if ($form.WindowState -eq [System.Windows.Forms.FormWindowState]::Minimized) {
            try { $form.Hide() } catch {}
        }
    })
} catch {}

# === PATCH NOTIFYICON END ===
$form.Add_Shown({
    $splashKillerTimer.Start()
    try { Scan-BrowserProcesses } catch {
        $lblStatus.Text = "Gagal scan: $($_.Exception.Message)"
        $lblStatus.ForeColor = [System.Drawing.Color]::Red
        Set-Tab1ControlsEnabled $true
    }
    try { Scan-TopProcesses } catch {}
        try {
        if ($lblMemCaption -and $cmbMemSpeed.SelectedItem) {
            $lblMemCaption.Text = "Update tiap $($cmbMemSpeed.SelectedItem.ToString())."
        }
    } catch {}
        # Muat status Toggle di Tray sesuai Registry
try {
    if ($null -ne $script:trayItemMonitor) { $script:trayItemMonitor.Checked = $chkMonitorActive.Checked }
    if ($null -ne $script:trayItemAutoKill) { $script:trayItemAutoKill.Checked = $chkAutoKillSuspect.Checked }
} catch {}
$monitorTimer.Start()
    Update-MemGraph
    $memGraphTimer.Start()
    Invoke-DiskCheck
    $diskTimer.Start()
    
    # --- PATCH FINAL: Paksa window melebar agar grafik tampil ---
    if (Get-Command Update-GraphSidebarSize -ErrorAction SilentlyContinue) {
        Update-GraphSidebarSize
    }
    Update-MemGraph
    Update-CpuGraph
    Update-DiskIoGraph
})

# === PATCH APPLY TRAY GRAPH ON STARTUP ===
# Setelah semua UI siap, paksa nyalakan timer jika statusnya On (1) di registry
try {
    $savedTray = [int](Get-SavedSetting -Name "ShowTrayMem" -Default 0)
    if ($savedTray -eq 1) {
        # Set centang di menu Tampilan & Tray
        $script:menuItemTaskbarMemIcon.Checked = $true
        $script:trayItemMemToggle.Checked = $true
        
        # Nyalakan timer
        if (Get-Command Update-TrayMemoryIcon -ErrorAction SilentlyContinue) {
            $script:TrayGraphTimer.Start()
            Update-TrayMemoryIcon
        }
    }
} catch {}
# =========================================
[System.Windows.Forms.Application]::Run($form)



























































