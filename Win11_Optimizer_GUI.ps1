<#
.SYNOPSIS
    Windows 11 AIO Optimizer & Utility Suite v2.0 (Win11 Fluent GUI) by vermaG
.DESCRIPTION
    Standalone, zero-dependency PowerShell WPF GUI styled after Windows 11 Settings (Fluent Design)
    with native DWM Mica Alt / Mica / Acrylic backdrop, Light & Dark mode, fast in-process .NET
    Registry engine, live tweak detection, preset profiles, and non-blocking async command runner.

    Modules included:
      1. AIO Tweaks & Default Reversal (Live Applied/Partial/Default badges + JSON Profiles)
      2. Appx Bloatware Uninstaller (Searchable checklist + Common Bloat quick-select)
      3. System Maintenance & Network (SFC/DISM Repair, Junk/Cache Cleaner, DNS Switcher)
      4. Power & Windows Update Controls (Ultimate Performance, Hibernation, Fast Startup, WU)
      5. Native NVMe Commands Support Patcher (v1.22 with live status & SafeBoot)
      6. Device Driver Backup & Restore (DISM / PnPUtil / Device Manager)
      7. Group Policy (gpedit.msc) Enabler & Remover for Windows Home Editions
      8. Virtualization & Hyper-V Manager (VBS / LSA / Hypervisor / Hyper-V DISM)
      9. Hardware Dashboard & Quick Admin Tools

    Compatible with Windows PowerShell 5.1, PowerShell 7+, and Invoke-ps2exe (-noConsole -STA -requireAdmin).
#>

# ==============================================================================
# 1. AUTO-ELEVATION & STA THREAD CHECK (Script + PS2EXE Safe)
# ==============================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
$isSTA = [System.Threading.Thread]::CurrentThread.ApartmentState -eq 'STA'

if (-not $isAdmin -or -not $isSTA) {
    if ($PSCommandPath) {
        $exe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
        $argList = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File `"$PSCommandPath`""
        Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs
    } else {
        $selfExe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        Start-Process -FilePath $selfExe -Verb RunAs
    }
    exit
}

# ==============================================================================
# 2. LOAD .NET ASSEMBLIES & DWM BACKDROP P/INVOKE (Zero External Dependencies)
# ==============================================================================
Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Windows.Forms

if (-not ([System.Management.Automation.PSTypeName]'Win11DwmBackdrop').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class Win11DwmBackdrop {
    [StructLayout(LayoutKind.Sequential)]
    public struct MARGINS {
        public int cxLeftWidth;
        public int cxRightWidth;
        public int cyTopHeight;
        public int cyBottomHeight;
    }

    [DllImport("dwmapi.dll")]
    public static extern int DwmExtendFrameIntoClientArea(IntPtr hWnd, ref MARGINS pMarInset);

    [DllImport("dwmapi.dll")]
    public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    public static void ApplyBackdrop(IntPtr hwnd, int backdropType, int isDark) {
        MARGINS margins = new MARGINS { cxLeftWidth = -1, cxRightWidth = -1, cyTopHeight = -1, cyBottomHeight = -1 };
        DwmExtendFrameIntoClientArea(hwnd, ref margins);

        // DWMWA_USE_IMMERSIVE_DARK_MODE = 20
        int darkMode = isDark;
        DwmSetWindowAttribute(hwnd, 20, ref darkMode, sizeof(int));

        // DWMWA_SYSTEMBACKDROP_TYPE = 38 (2 = Mica, 3 = Acrylic, 4 = Mica Alt)
        int type = backdropType;
        DwmSetWindowAttribute(hwnd, 38, ref type, sizeof(int));
    }
}
"@
}

# ==============================================================================
# 3. GLOBAL CONFIGURATION & DATA
# ==============================================================================
$ScriptDir = if ($PSCommandPath) { Split-Path -Parent $PSCommandPath } else { [AppDomain]::CurrentDomain.BaseDirectory }
$Script:IsDarkMode = $false
$Script:BackdropCode = 4 # Default: Mica Alt (Title Bar effect)
$Script:ActivePage = 'PageAIO'
$Script:AllAppxItems = @()

# NVMe Patcher Config (v1.22)
$NVMeRegPath = "HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides"
$NVMeSafeModeGuid = "{75416E63-5912-4DFA-AE8F-3EFACCAFFB14}"
$NVMeFeatures = [ordered]@{
    "1853569164" = "UxAccOptimization"
    "156965516"  = "Standalone_Future"
    "1176759950" = "Servicing_NativeNVME"
    "1409234060" = "NativeNVMeStackEnableForClientOS"
    "735209102"  = "NativeNVMeStackForGeClient"
    "2525490830" = "NativeNVMeStackForGeServer"
    "3244671118" = "Additional_Feature_3244671118"
}

$PhotoViewerExts = @(".bmp",".cr2",".dib",".gif",".ico",".jfif",".jpe",".jpeg",".jpg",".jxr",".png",".tif",".tiff",".wdp")

# Common Bloatware Appx Name Patterns (safe to suggest)
$CommonBloatPatterns = @(
    "Clipchamp","BingNews","BingWeather","BingSearch","MicrosoftSolitaireCollection",
    "WindowsFeedbackHub","GetHelp","Getstarted","MicrosoftOfficeHub","Todos",
    "PowerAutomateDesktop","WindowsAlarms","WindowsMaps","ZuneMusic","ZuneVideo",
    "MicrosoftStickyNotes","QuickAssist","Windows.DevHome","OutlookForWindows",
    "YourPhone","Teams","Copilot","People","MixedReality","OneConnect","3DViewer","SkypeApp"
)

# ==============================================================================
# 4. XAML UI DEFINITION (Windows 11 Fluent + Dynamic Light/Dark Mica)
# ==============================================================================
[xml]$Xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Windows 11 AIO Optimizer Suite v2.0 — by vermaG"
        Height="790" Width="1100" MinHeight="680" MinWidth="940"
        WindowStartupLocation="CenterScreen"
        Background="Transparent"
        FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="13">

    <Window.Resources>
        <!-- Dynamic Theme Brushes (Swapped live on Light/Dark toggle) -->
        <SolidColorBrush x:Key="CardBg" Color="#B8FFFFFF"/>
        <SolidColorBrush x:Key="CardBorder" Color="#26000000"/>
        <SolidColorBrush x:Key="SurfaceTint" Color="#30FFFFFF"/>
        <SolidColorBrush x:Key="FooterBg" Color="#7AFFFFFF"/>
        <SolidColorBrush x:Key="DividerBrush" Color="#1F000000"/>
        <SolidColorBrush x:Key="TextPrimary" Color="#1A1A1A"/>
        <SolidColorBrush x:Key="TextSecondary" Color="#555555"/>
        <SolidColorBrush x:Key="BtnBg" Color="#E6FFFFFF"/>
        <SolidColorBrush x:Key="BtnBorder" Color="#30000000"/>
        <SolidColorBrush x:Key="BtnHover" Color="#FFF5F5F5"/>
        <SolidColorBrush x:Key="ListBg" Color="#CCFFFFFF"/>
        <SolidColorBrush x:Key="NavActiveBg" Color="#B8E5F1FB"/>
        <SolidColorBrush x:Key="NavActiveFg" Color="#005A9E"/>
        <SolidColorBrush x:Key="NavHoverBg" Color="#22000000"/>
        <SolidColorBrush x:Key="WarnBg" Color="#E6FFF5F5"/>
        <SolidColorBrush x:Key="WarnFg" Color="#9B1C1C"/>
        <SolidColorBrush x:Key="WarnBorder" Color="#E0A5A5"/>
        <SolidColorBrush x:Key="WarnHover" Color="#FFFDE8E8"/>

        <!-- Win11 Accent Primary Button -->
        <Style x:Key="Win11AccentButton" TargetType="Button">
            <Setter Property="Foreground" Value="#FFFFFF"/>
            <Setter Property="Background" Value="#0067C0"/>
            <Setter Property="BorderBrush" Value="#005A9E"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="14,7"/>
            <Setter Property="Margin" Value="4,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="5" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#1975C5"/>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="#005299"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Win11 Standard Neutral Button -->
        <Style x:Key="Win11Button" TargetType="Button">
            <Setter Property="Foreground" Value="{DynamicResource TextPrimary}"/>
            <Setter Property="Background" Value="{DynamicResource BtnBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource BtnBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="FontWeight" Value="SemiBold"/>
            <Setter Property="Padding" Value="12,6"/>
            <Setter Property="Margin" Value="4,0"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="5" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource BtnHover}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Win11 Caution / Revert Button -->
        <Style x:Key="Win11WarnButton" TargetType="Button" BasedOn="{StaticResource Win11Button}">
            <Setter Property="Foreground" Value="{DynamicResource WarnFg}"/>
            <Setter Property="Background" Value="{DynamicResource WarnBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource WarnBorder}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}"
                                BorderBrush="{TemplateBinding BorderBrush}"
                                BorderThickness="{TemplateBinding BorderThickness}"
                                CornerRadius="5" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource WarnHover}"/>
                            </Trigger>
                            <Trigger Property="IsEnabled" Value="False">
                                <Setter Property="Opacity" Value="0.45"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Win11 Sidebar Navigation Button -->
        <Style x:Key="NavButton" TargetType="Button">
            <Setter Property="Foreground" Value="{DynamicResource TextPrimary}"/>
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="BorderThickness" Value="0"/>
            <Setter Property="HorizontalContentAlignment" Value="Left"/>
            <Setter Property="Padding" Value="12,8"/>
            <Setter Property="Margin" Value="8,1.5"/>
            <Setter Property="FontSize" Value="12.5"/>
            <Setter Property="Cursor" Value="Hand"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border x:Name="Bd" Background="{TemplateBinding Background}" CornerRadius="6" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="Left" VerticalAlignment="Center"/>
                        </Border>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Setter TargetName="Bd" Property="Background" Value="{DynamicResource NavHoverBg}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Win11 Settings Card -->
        <Style x:Key="Win11Card" TargetType="Border">
            <Setter Property="Background" Value="{DynamicResource CardBg}"/>
            <Setter Property="BorderBrush" Value="{DynamicResource CardBorder}"/>
            <Setter Property="BorderThickness" Value="1"/>
            <Setter Property="CornerRadius" Value="8"/>
            <Setter Property="Padding" Value="14,11"/>
            <Setter Property="Margin" Value="0,0,0,10"/>
        </Style>

        <Style TargetType="CheckBox">
            <Setter Property="Foreground" Value="{DynamicResource TextPrimary}"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Cursor" Value="Hand"/>
        </Style>
    </Window.Resources>

    <Grid>
        <Grid.ColumnDefinitions>
            <ColumnDefinition Width="232"/>
            <ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>
        <Grid.RowDefinitions>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <!-- ================================================================ -->
        <!-- LEFT NAVIGATION SIDEBAR (Pure DWM Mica / Acrylic)                -->
        <!-- ================================================================ -->
        <Border Grid.Column="0" Grid.Row="0" Background="Transparent" BorderBrush="{DynamicResource DividerBrush}" BorderThickness="0,0,1,0">
            <DockPanel>
                <!-- Brand & System Header -->
                <StackPanel DockPanel.Dock="Top" Margin="16,14,14,10">
                    <TextBlock Text="Win11 Optimizer" FontSize="19" FontWeight="Bold" Foreground="{DynamicResource TextPrimary}"/>
                    <TextBlock Text="v2.0  •  by vermaG" FontSize="11.5" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,6"/>
                    <Border Background="#280067C0" BorderBrush="#550067C0" BorderThickness="1" CornerRadius="4" Padding="8,3" HorizontalAlignment="Left">
                        <TextBlock Text="Administrator" Foreground="#0078D4" FontSize="11" FontWeight="SemiBold"/>
                    </Border>
                    <TextBlock x:Name="TxtSysInfo" Text="Detecting Windows..." Foreground="{DynamicResource TextSecondary}" FontSize="11" TextWrapping="Wrap" Margin="0,6,0,0"/>
                </StackPanel>

                <!-- Appearance Controls (Bottom) -->
                <StackPanel DockPanel.Dock="Bottom" VerticalAlignment="Bottom" Margin="14,8,14,12">
                    <TextBlock Text="Appearance" Foreground="{DynamicResource TextSecondary}" FontSize="11" FontWeight="SemiBold" Margin="0,0,0,4"/>
                    <Grid Margin="0,0,0,6">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>
                        <Button x:Name="BtnThemeLight" Grid.Column="0" Content="Light" Style="{StaticResource Win11Button}" Padding="6,4" Margin="0,0,3,0" FontSize="11.5"/>
                        <Button x:Name="BtnThemeDark" Grid.Column="1" Content="Dark" Style="{StaticResource Win11Button}" Padding="6,4" Margin="3,0,0,0" FontSize="11.5"/>
                    </Grid>
                    <ComboBox x:Name="CmbBackdrop" SelectedIndex="0" FontSize="11.5" Padding="7,4" Cursor="Hand">
                        <ComboBoxItem Content="Mica Alt (Title Bar)" Tag="4"/>
                        <ComboBoxItem Content="Mica (Standard)" Tag="2"/>
                        <ComboBoxItem Content="Acrylic (Frosted)" Tag="3"/>
                    </ComboBox>
                </StackPanel>

                <!-- Navigation Items -->
                <ScrollViewer VerticalScrollBarVisibility="Auto">
                    <StackPanel Margin="0,2,0,0">
                        <Button x:Name="NavAIO" Content="AIO Tweaks &amp; Revert" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavAppx" Content="Appx Bloatware Manager" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavMaint" Content="Maintenance &amp; Network" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavPower" Content="Power &amp; Updates" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavNVMe" Content="Native NVMe Patcher" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavDrivers" Content="Driver Backup &amp; Restore" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavGpedit" Content="Group Policy (gpedit)" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavVirt" Content="Virtualization &amp; Hyper-V" Style="{StaticResource NavButton}"/>
                        <Button x:Name="NavDash" Content="System Info &amp; Tools" Style="{StaticResource NavButton}"/>
                    </StackPanel>
                </ScrollViewer>
            </DockPanel>
        </Border>

        <!-- ================================================================ -->
        <!-- RIGHT CONTENT AREA + LIVE ACTIVITY LOG                           -->
        <!-- ================================================================ -->
        <Grid Grid.Column="1" Grid.Row="0" Background="{DynamicResource SurfaceTint}">
            <Grid.RowDefinitions>
                <RowDefinition Height="*"/>
                <RowDefinition Height="155"/>
            </Grid.RowDefinitions>

            <!-- PAGE CONTAINER -->
            <Grid Grid.Row="0" Margin="20,14,20,6">

                <!-- ======================================================== -->
                <!-- PAGE 1: AIO TWEAKS & REVERSAL (LIVE BADGES + PROFILES)   -->
                <!-- ======================================================== -->
                <Grid x:Name="PageAIO" Visibility="Visible">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>

                    <!-- Header + Selection Controls -->
                    <Grid Grid.Row="0" Margin="0,0,0,8">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <StackPanel Grid.Column="0">
                            <TextBlock Text="AIO Tweaks &amp; Default Reversal" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Live registry state detected automatically. Apply or revert in seconds." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>
                        <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Center">
                            <Button x:Name="BtnRefreshAIO" Content="Rescan" Style="{StaticResource Win11Button}" Padding="10,5"/>
                            <Button x:Name="BtnSelectAll" Content="Select All" Style="{StaticResource Win11Button}" Padding="10,5"/>
                            <Button x:Name="BtnSelectNone" Content="Clear" Style="{StaticResource Win11Button}" Padding="10,5"/>
                        </StackPanel>
                    </Grid>

                    <!-- Preset Profiles & JSON Bar -->
                    <Border Grid.Row="1" Style="{StaticResource Win11Card}" Padding="10,7" Margin="0,0,0,8">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="Auto"/>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Grid.Column="0" Text="Presets:" VerticalAlignment="Center" FontWeight="SemiBold" Foreground="{DynamicResource TextSecondary}" Margin="2,0,8,0" FontSize="12"/>
                            <StackPanel Grid.Column="1" Orientation="Horizontal">
                                <Button x:Name="BtnPresetGaming" Content="Gaming Minimal" Style="{StaticResource Win11Button}" Padding="10,4" FontSize="12"/>
                                <Button x:Name="BtnPresetPrivacy" Content="Privacy Focused" Style="{StaticResource Win11Button}" Padding="10,4" FontSize="12"/>
                            </StackPanel>
                            <StackPanel Grid.Column="2" Orientation="Horizontal">
                                <Button x:Name="BtnExportProfile" Content="Export JSON" Style="{StaticResource Win11Button}" Padding="10,4" FontSize="12"/>
                                <Button x:Name="BtnImportProfile" Content="Import JSON" Style="{StaticResource Win11Button}" Padding="10,4" FontSize="12"/>
                            </StackPanel>
                        </Grid>
                    </Border>

                    <!-- 6 Category Cards with Live Status Badges -->
                    <ScrollViewer Grid.Row="2" VerticalScrollBarVisibility="Auto">
                        <UniformGrid Columns="2" Margin="0,0,4,0">
                            <Border Style="{StaticResource Win11Card}" Margin="0,0,6,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkBloatStart" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="Bloatware, Start Menu &amp; OneDrive"/>
                                        <Border x:Name="BdgBloatStart" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgBloatStart" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Removes DevHome Appx &amp; OOBE schedulers, disables Chat, clears Start pins &amp; Education policy, blocks Content Delivery/suggestions, mutes tip toasts, and hides OneDrive."/>
                                </StackPanel>
                            </Border>

                            <Border Style="{StaticResource Win11Card}" Margin="6,0,0,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkAiEdge" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="AI, Copilot, Recall &amp; Edge Cleanup"/>
                                        <Border x:Name="BdgAiEdge" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgAiEdge" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Disables Windows Copilot, Recall AI data analysis, Device Insights, Explorer AI search suggestions, Notepad &amp; Paint AI tools, Edge Copilot/Sidebar, and Edge ads."/>
                                </StackPanel>
                            </Border>

                            <Border Style="{StaticResource Win11Card}" Margin="0,0,6,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkWidgets" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="Widgets, News &amp; Feeds"/>
                                        <Border x:Name="BdgWidgets" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgWidgets" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Disables Taskbar Widgets, News and Interests (HKLM/HKCU Dsh &amp; Windows Feeds). Revert restores PolicyManager &amp; Feeds keys cleanly."/>
                                </StackPanel>
                            </Border>

                            <Border Style="{StaticResource Win11Card}" Margin="6,0,0,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkPrivacy" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="Privacy, Telemetry &amp; Services"/>
                                        <Border x:Name="BdgPrivacy" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgPrivacy" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Disables Cortana, Activity Feed, Telemetry, Advertising ID, WER, Location/Maps updates, Ink/Text collection, telemetry services (DiagTrack, DPS, WerSvc, WSAIFabricSvc), and TaskCache entries."/>
                                </StackPanel>
                            </Border>

                            <Border Style="{StaticResource Win11Card}" Margin="0,0,6,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkPerfGaming" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="Performance, Gaming, VBS &amp; Hardware"/>
                                        <Border x:Name="BdgPerfGaming" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgPerfGaming" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Optimizes SystemResponsiveness &amp; Games GPU/CPU priority, disables GameDVR &amp; NTFS LastAccess, prevents BitLocker auto-encrypt, disables VBS/Device Guard, Bluetooth Absolute Volume, and AMD Fastboot USB fix."/>
                                </StackPanel>
                            </Border>

                            <Border Style="{StaticResource Win11Card}" Margin="6,0,0,8">
                                <StackPanel>
                                    <Grid>
                                        <Grid.ColumnDefinitions>
                                            <ColumnDefinition Width="*"/>
                                            <ColumnDefinition Width="Auto"/>
                                        </Grid.ColumnDefinitions>
                                        <CheckBox x:Name="ChkClassicUI" Grid.Column="0" IsChecked="True" FontWeight="SemiBold" FontSize="13" Content="Explorer UX, Context Menus &amp; Photo Viewer"/>
                                        <Border x:Name="BdgClassicUI" Grid.Column="1" CornerRadius="4" Padding="6,2" VerticalAlignment="Center">
                                            <TextBlock x:Name="TxtBdgClassicUI" Text="..." FontSize="10.5" FontWeight="Bold"/>
                                        </Border>
                                    </Grid>
                                    <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="11.5" Margin="22,4,0,0"
                                               Text="Opens Explorer to This PC, shows file extensions, enables Taskbar End Task &amp; Enthusiast copy dialog, adds 'Open Command Window Here' &amp; 'Copy as Path', and restores Classic Photo Viewer."/>
                                </StackPanel>
                            </Border>
                        </UniformGrid>
                    </ScrollViewer>

                    <!-- Action Bar -->
                    <Grid Grid.Row="3" Margin="0,6,0,0">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <CheckBox x:Name="ChkRestorePoint" Grid.Column="0" VerticalAlignment="Center" IsChecked="False"
                                  Content="Create System Restore Point before applying (adds ~15-30s)"/>
                        <StackPanel Grid.Column="1" Orientation="Horizontal">
                            <Button x:Name="BtnApplyAIO" Content="Apply Selected Tweaks" Style="{StaticResource Win11AccentButton}" Padding="16,7"/>
                            <Button x:Name="BtnRevertAIO" Content="Revert Selected to Defaults" Style="{StaticResource Win11WarnButton}" Padding="16,7"/>
                        </StackPanel>
                    </Grid>
                </Grid>

                <!-- ======================================================== -->
                <!-- PAGE 2: APPX BLOATWARE UNINSTALLER                       -->
                <!-- ======================================================== -->
                <Grid x:Name="PageAppx" Visibility="Collapsed">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>

                    <StackPanel Grid.Row="0" Margin="0,0,0,10">
                        <TextBlock Text="Appx Bloatware Manager" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                        <TextBlock Text="Scan installed Microsoft Store / pre-installed apps and remove selected packages cleanly." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                    </StackPanel>

                    <Border Grid.Row="1" Style="{StaticResource Win11Card}" Padding="10,8" Margin="0,0,0,8">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBox x:Name="TxtAppxSearch" Grid.Column="0" Padding="8,5" FontSize="12.5" VerticalContentAlignment="Center"
                                     Background="{DynamicResource ListBg}" Foreground="{DynamicResource TextPrimary}" BorderBrush="{DynamicResource CardBorder}"
                                     ToolTip="Type to filter installed apps..."/>
                            <StackPanel Grid.Column="1" Orientation="Horizontal" Margin="8,0,0,0">
                                <Button x:Name="BtnAppxScan" Content="Scan Apps" Style="{StaticResource Win11AccentButton}" Padding="12,5"/>
                                <Button x:Name="BtnAppxSelectBloat" Content="Select Common Bloat" Style="{StaticResource Win11Button}" Padding="12,5"/>
                                <Button x:Name="BtnAppxClearSel" Content="Uncheck All" Style="{StaticResource Win11Button}" Padding="10,5"/>
                            </StackPanel>
                        </Grid>
                    </Border>

                    <Border Grid.Row="2" Style="{StaticResource Win11Card}" Padding="8">
                        <ListBox x:Name="LstAppx" Background="Transparent" BorderThickness="0" ScrollViewer.HorizontalScrollBarVisibility="Disabled"/>
                    </Border>

                    <Grid Grid.Row="3" Margin="0,6,0,0">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="*"/>
                            <ColumnDefinition Width="Auto"/>
                        </Grid.ColumnDefinitions>
                        <TextBlock x:Name="TxtAppxCount" Grid.Column="0" VerticalAlignment="Center" Foreground="{DynamicResource TextSecondary}" FontSize="12" Text="Click 'Scan Apps' to load installed UWP/Store packages."/>
                        <Button x:Name="BtnAppxRemove" Grid.Column="1" Content="Remove Selected Apps" Style="{StaticResource Win11WarnButton}" Padding="16,7"/>
                    </Grid>
                </Grid>

                <!-- ======================================================== -->
                <!-- PAGE 3: SYSTEM MAINTENANCE, CLEANUP & NETWORK            -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PageMaint" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <StackPanel Margin="0,0,0,10">
                            <TextBlock Text="System Maintenance, Cleanup &amp; Network" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Non-blocking repair utilities, deep cache cleaner, and one-click DNS / network reset." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>

                        <!-- Junk & Cache Cleaner -->
                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="1. Junk &amp; Temp Cache Cleaner" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <WrapPanel Margin="0,6,0,10">
                                    <CheckBox x:Name="ChkCleanUserTemp" IsChecked="True" Content="User %TEMP%" Margin="0,2,16,2"/>
                                    <CheckBox x:Name="ChkCleanWinTemp" IsChecked="True" Content="Windows\Temp" Margin="0,2,16,2"/>
                                    <CheckBox x:Name="ChkCleanWUCache" IsChecked="True" Content="Windows Update Cache" Margin="0,2,16,2"/>
                                    <CheckBox x:Name="ChkCleanDXCache" IsChecked="True" Content="DirectX Shader Cache" Margin="0,2,16,2"/>
                                    <CheckBox x:Name="ChkCleanRecycle" IsChecked="False" Content="Empty Recycle Bin" Margin="0,2,16,2"/>
                                </WrapPanel>
                                <Button x:Name="BtnRunCleaner" HorizontalAlignment="Left" Content="Clean Selected Caches" Style="{StaticResource Win11AccentButton}"/>
                            </StackPanel>
                        </Border>

                        <!-- System Integrity Repair -->
                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="2. System File &amp; Image Repair (Runs Async)" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,3,0,10"
                                           Text="Repairs corrupted Windows system files and WinSxS component store while keeping the UI responsive."/>
                                <WrapPanel>
                                    <Button x:Name="BtnRunSFC" Content="Run SFC /scannow" Style="{StaticResource Win11Button}" Margin="0,2,8,2"/>
                                    <Button x:Name="BtnRunDISMHealth" Content="DISM RestoreHealth" Style="{StaticResource Win11Button}" Margin="0,2,8,2"/>
                                    <Button x:Name="BtnRunDISMCleanup" Content="DISM StartComponentCleanup" Style="{StaticResource Win11Button}" Margin="0,2,8,2"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <!-- Network & DNS Toolkit -->
                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="3. Network Reset &amp; One-Click DNS Switcher" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,3,0,10"
                                           Text="Applies DNS servers to all active (Up) network adapters, or flushes DNS and resets Winsock/TCP-IP."/>
                                <WrapPanel Margin="0,0,0,8">
                                    <Button x:Name="BtnDnsCloudflare" Content="Cloudflare (1.1.1.1)" Style="{StaticResource Win11AccentButton}" Margin="0,2,6,2"/>
                                    <Button x:Name="BtnDnsGoogle" Content="Google (8.8.8.8)" Style="{StaticResource Win11Button}" Margin="0,2,6,2"/>
                                    <Button x:Name="BtnDnsQuad9" Content="Quad9 (9.9.9.9)" Style="{StaticResource Win11Button}" Margin="0,2,6,2"/>
                                    <Button x:Name="BtnDnsAuto" Content="Automatic (DHCP)" Style="{StaticResource Win11Button}" Margin="0,2,6,2"/>
                                </WrapPanel>
                                <WrapPanel>
                                    <Button x:Name="BtnFlushDns" Content="Flush DNS Cache" Style="{StaticResource Win11Button}" Margin="0,2,8,2"/>
                                    <Button x:Name="BtnResetNet" Content="Reset Winsock &amp; TCP/IP" Style="{StaticResource Win11WarnButton}" Margin="0,2,8,2"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ======================================================== -->
                <!-- PAGE 4: POWER, BOOT & WINDOWS UPDATE CONTROLS            -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PagePower" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <StackPanel Margin="0,0,0,10">
                            <TextBlock Text="Power, Boot &amp; Windows Update Controls" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Manage Ultimate Performance power plan, Hibernation, Fast Startup (dual-boot friendly), and Windows Update policies." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>

                        <Border Style="{StaticResource Win11Card}">
                            <Grid>
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="*"/>
                                    <ColumnDefinition Width="Auto"/>
                                </Grid.ColumnDefinitions>
                                <StackPanel Grid.Column="0">
                                    <TextBlock Text="Live Power &amp; Update Status" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                    <TextBlock x:Name="TxtPowerStatus" Margin="0,5,0,0" FontFamily="Cascadia Mono, Consolas" FontSize="12" Foreground="{DynamicResource TextSecondary}" Text="Checking power &amp; update settings..."/>
                                </StackPanel>
                                <Button x:Name="BtnPowerRefresh" Grid.Column="1" VerticalAlignment="Center" Content="Refresh" Style="{StaticResource Win11Button}"/>
                            </Grid>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Power Plan, Hibernation &amp; Fast Startup" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,3,0,10"
                                           Text="Disabling Hibernation deletes hiberfil.sys (freeing several GB of SSD space). Disabling Fast Startup prevents Windows from locking NTFS drives on dual-boot systems."/>
                                <WrapPanel>
                                    <Button x:Name="BtnUltimatePerf" Content="Enable Ultimate Performance Plan" Style="{StaticResource Win11AccentButton}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnHiberOff" Content="Disable Hibernation" Style="{StaticResource Win11WarnButton}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnHiberOn" Content="Enable Hibernation" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnFastBootOff" Content="Disable Fast Startup" Style="{StaticResource Win11WarnButton}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnFastBootOn" Content="Enable Fast Startup" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Windows Update Policies" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,3,0,10"
                                           Text="Stop Windows Update from silently overwriting GPU/chipset drivers, or pause updates for 35 days."/>
                                <WrapPanel>
                                    <Button x:Name="BtnBlockWUDrivers" Content="Block Driver Updates via WU" Style="{StaticResource Win11AccentButton}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnAllowWUDrivers" Content="Allow Driver Updates" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnPauseWU" Content="Pause Updates (35 Days)" Style="{StaticResource Win11WarnButton}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnResumeWU" Content="Resume Updates" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ======================================================== -->
                <!-- PAGE 5: NATIVE NVME PATCHER (v1.22)                      -->
                <!-- ======================================================== -->
                <Grid x:Name="PageNVMe" Visibility="Collapsed">
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                        <RowDefinition Height="Auto"/>
                    </Grid.RowDefinitions>

                    <StackPanel Grid.Row="0" Margin="0,0,0,10">
                        <TextBlock Text="Native NVMe Patcher (v1.22)" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                        <TextBlock x:Name="TxtNvmeWarning" FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"
                                   Text="Requires Windows 11 Germanium Build (26100+). Intel 660p SSDs are known not to work with Native NVMe."/>
                    </StackPanel>

                    <Border Grid.Row="1" Style="{StaticResource Win11Card}">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Grid.Column="0" Text="Overall Native NVMe Stack Status" VerticalAlignment="Center" FontWeight="SemiBold" FontSize="13.5" Foreground="{DynamicResource TextPrimary}"/>
                            <Border x:Name="BdrNvmeOverall" Grid.Column="1" CornerRadius="5" Padding="12,4" Background="#F3F3F3" BorderBrush="#D6D6D6" BorderThickness="1">
                                <TextBlock x:Name="TxtNvmeOverall" Text="CHECKING..." FontWeight="Bold" FontSize="12"/>
                            </Border>
                        </Grid>
                    </Border>

                    <Grid Grid.Row="2">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="1.2*"/>
                            <ColumnDefinition Width="1*"/>
                        </Grid.ColumnDefinitions>
                        <Border Grid.Column="0" Style="{StaticResource Win11Card}" Margin="0,0,6,0">
                            <DockPanel>
                                <TextBlock DockPanel.Dock="Top" Text="FeatureManagement Registry Overrides" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,6"/>
                                <ListBox x:Name="LstNvmeFeatures" BorderBrush="{DynamicResource CardBorder}" Background="{DynamicResource ListBg}" FontFamily="Cascadia Mono, Consolas" FontSize="11.5"/>
                            </DockPanel>
                        </Border>
                        <Border Grid.Column="1" Style="{StaticResource Win11Card}" Margin="6,0,0,0">
                            <DockPanel>
                                <TextBlock DockPanel.Dock="Top" Text="SafeBoot Configurations (GUID &amp; nvmedisk)" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,6"/>
                                <ListBox x:Name="LstNvmeSafeBoot" BorderBrush="{DynamicResource CardBorder}" Background="{DynamicResource ListBg}" FontFamily="Cascadia Mono, Consolas" FontSize="11.5"/>
                            </DockPanel>
                        </Border>
                    </Grid>

                    <StackPanel Grid.Row="3" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,10,0,0">
                        <Button x:Name="BtnNvmeRefresh" Content="Refresh Status" Style="{StaticResource Win11Button}"/>
                        <Button x:Name="BtnNvmeEnable" Content="Enable Native NVMe" Style="{StaticResource Win11AccentButton}"/>
                        <Button x:Name="BtnNvmeDisable" Content="Disable Native NVMe" Style="{StaticResource Win11WarnButton}"/>
                    </StackPanel>
                </Grid>

                <!-- ======================================================== -->
                <!-- PAGE 6: DRIVER BACKUP & RESTORE                          -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PageDrivers" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <StackPanel Margin="0,0,0,10">
                            <TextBlock Text="Device Driver Backup &amp; Restore" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Export or restore all third-party drivers asynchronously using DISM and PnPUtil." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Backup All 3rd-Party Device Drivers (DISM)" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,4,0,10"
                                           Text="Exports all installed third-party drivers into a chosen folder (an external drive or secondary partition is recommended)."/>
                                <Grid>
                                    <Grid.ColumnDefinitions>
                                        <ColumnDefinition Width="Auto"/>
                                        <ColumnDefinition Width="*"/>
                                    </Grid.ColumnDefinitions>
                                    <Button x:Name="BtnBackupDrivers" Grid.Column="0" Content="Select Folder &amp; Backup Drivers" Style="{StaticResource Win11AccentButton}"/>
                                    <TextBlock x:Name="TxtLastBackupPath" Grid.Column="1" VerticalAlignment="Center" Margin="12,0,0,0" Foreground="{DynamicResource TextSecondary}" TextTrimming="CharacterEllipsis"/>
                                </Grid>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Restore All 3rd-Party Device Drivers (PnPUtil)" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,4,0,10"
                                           Text="Installs all .inf drivers recursively from a previously exported backup folder. Windows may automatically restart if required—save open work first."/>
                                <Button x:Name="BtnRestoreDrivers" HorizontalAlignment="Left" Content="Select Backup Folder &amp; Restore Drivers" Style="{StaticResource Win11WarnButton}"/>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Manual Restore via Device Manager" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,4,0,10"
                                           Text="Open Windows Device Manager to update or restore an individual device driver manually from your backup folder."/>
                                <Button x:Name="BtnOpenDevMgmt" HorizontalAlignment="Left" Content="Open Device Manager (devmgmt.msc)" Style="{StaticResource Win11Button}"/>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ======================================================== -->
                <!-- PAGE 7: GROUP POLICY (GPEDIT.MSC)                        -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PageGpedit" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <StackPanel Margin="0,0,0,10">
                            <TextBlock Text="Group Policy (gpedit.msc) Manager" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Install or remove Windows Local Group Policy Editor servicing packages." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock x:Name="TxtGpeditStatus" FontWeight="SemiBold" FontSize="13.5" Foreground="{DynamicResource TextPrimary}" Text="Checking Windows Edition and gpedit.msc availability..."/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,6,0,10"
                                           Text="Installs Microsoft-Windows-GroupPolicy-ClientExtensions and ClientTools servicing packages via DISM so gpedit.msc works on Windows 11 Home / Home Single Language editions."/>
                                <CheckBox x:Name="ChkGpeditHomeOnly" IsChecked="True" Margin="0,0,0,12" Content="Smart Edition Check (only install/remove on Core / Home editions)"/>
                                <StackPanel Orientation="Horizontal">
                                    <Button x:Name="BtnGpeditEnable" Content="Enable Group Policy (DISM)" Style="{StaticResource Win11AccentButton}"/>
                                    <Button x:Name="BtnGpeditRemove" Content="Remove Added GP Packages" Style="{StaticResource Win11WarnButton}"/>
                                    <Button x:Name="BtnGpeditLaunch" Content="Launch gpedit.msc" Style="{StaticResource Win11Button}"/>
                                </StackPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ======================================================== -->
                <!-- PAGE 8: VIRTUALIZATION & HYPER-V                         -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PageVirt" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <StackPanel Margin="0,0,0,10">
                            <TextBlock Text="Virtualization &amp; Hyper-V" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                            <TextBlock Text="Manage VBS, Credential Guard, Hypervisor launch type, and Hyper-V packages." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                        </StackPanel>

                        <Border Style="{StaticResource Win11Card}">
                            <Grid>
                                <Grid.ColumnDefinitions>
                                    <ColumnDefinition Width="*"/>
                                    <ColumnDefinition Width="Auto"/>
                                </Grid.ColumnDefinitions>
                                <StackPanel Grid.Column="0">
                                    <TextBlock Text="Current Virtualization Status" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                    <TextBlock x:Name="TxtVirtStatus" Margin="0,6,0,0" FontFamily="Cascadia Mono, Consolas" FontSize="12" Foreground="{DynamicResource TextSecondary}" Text="Checking VBS, LSA, Hypervisor &amp; Hyper-V status..."/>
                                </StackPanel>
                                <Button x:Name="BtnVirtRefresh" Grid.Column="1" VerticalAlignment="Center" Content="Refresh" Style="{StaticResource Win11Button}"/>
                            </Grid>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Secure Virtualization Toggle (VBS, Credential Guard &amp; Hypervisor)" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,4,0,10"
                                           Text="Toggles EnableVirtualizationBasedSecurity, RequirePlatformSecurityFeatures, LsaCfgFlags (Lsa &amp; DeviceGuard policy), and bcdedit hypervisorlaunchtype (off / auto)."/>
                                <StackPanel Orientation="Horizontal">
                                    <Button x:Name="BtnDisableSecVirt" Content="Disable Secure Virtualization (Off)" Style="{StaticResource Win11WarnButton}"/>
                                    <Button x:Name="BtnEnableSecVirt" Content="Enable Secure Virtualization (Auto)" Style="{StaticResource Win11AccentButton}"/>
                                </StackPanel>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Hyper-V Enabler (Windows 11 Home / All Editions)" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock TextWrapping="Wrap" Foreground="{DynamicResource TextSecondary}" FontSize="12" Margin="0,4,0,10"
                                           Text="Installs all *Hyper-V*.mum servicing packages via DISM and enables the Microsoft-Hyper-V feature including all sub-features."/>
                                <StackPanel Orientation="Horizontal">
                                    <Button x:Name="BtnEnableHyperV" Content="Install &amp; Enable Hyper-V (DISM)" Style="{StaticResource Win11AccentButton}"/>
                                    <Button x:Name="BtnDisableHyperV" Content="Disable Hyper-V Feature" Style="{StaticResource Win11WarnButton}"/>
                                </StackPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

                <!-- ======================================================== -->
                <!-- PAGE 9: SYSTEM INFO & QUICK ADMIN TOOLS                  -->
                <!-- ======================================================== -->
                <ScrollViewer x:Name="PageDash" Visibility="Collapsed" VerticalScrollBarVisibility="Auto">
                    <StackPanel>
                        <Grid Margin="0,0,0,10">
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <StackPanel Grid.Column="0">
                                <TextBlock Text="System Info &amp; Quick Admin Tools" FontSize="20" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}"/>
                                <TextBlock Text="Hardware overview, disk health, and instant Windows admin shortcuts." FontSize="12" Foreground="{DynamicResource TextSecondary}" Margin="0,1,0,0"/>
                            </StackPanel>
                            <Button x:Name="BtnDashRefresh" Grid.Column="1" VerticalAlignment="Center" Content="Refresh Hardware" Style="{StaticResource Win11Button}"/>
                        </Grid>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Hardware &amp; OS Summary" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,6"/>
                                <TextBlock x:Name="TxtHwSummary" FontFamily="Cascadia Mono, Consolas" FontSize="12" Foreground="{DynamicResource TextSecondary}" TextWrapping="Wrap" Text="Click 'Refresh Hardware' or open this tab to load system specs..."/>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Physical Disk Health" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,6"/>
                                <TextBlock x:Name="TxtDiskSummary" FontFamily="Cascadia Mono, Consolas" FontSize="12" Foreground="{DynamicResource TextSecondary}" TextWrapping="Wrap" Text="Checking physical disks..."/>
                            </StackPanel>
                        </Border>

                        <Border Style="{StaticResource Win11Card}">
                            <StackPanel>
                                <TextBlock Text="Quick Windows Admin Launchers" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource TextPrimary}" Margin="0,0,0,8"/>
                                <WrapPanel>
                                    <Button x:Name="BtnLaunchServices" Content="Services (services.msc)" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnLaunchDiskMgmt" Content="Disk Mgmt (diskmgmt.msc)" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnLaunchMsconfig" Content="System Config (msconfig)" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnLaunchRegedit" Content="Registry Editor" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnLaunchTaskMgr" Content="Task Manager" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                    <Button x:Name="BtnLaunchAppwiz" Content="Programs &amp; Features" Style="{StaticResource Win11Button}" Margin="0,3,6,3"/>
                                </WrapPanel>
                            </StackPanel>
                        </Border>
                    </StackPanel>
                </ScrollViewer>

            </Grid>

            <!-- LIVE ACTIVITY LOG -->
            <Border Grid.Row="1" Margin="20,2,20,10" Background="#E61E1E1E" BorderBrush="{DynamicResource CardBorder}" BorderThickness="1" CornerRadius="8">
                <Grid>
                    <Grid.RowDefinitions>
                        <RowDefinition Height="Auto"/>
                        <RowDefinition Height="*"/>
                    </Grid.RowDefinitions>
                    <Border Grid.Row="0" Background="#2B2B2B" CornerRadius="7,7,0,0" Padding="12,5">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width="*"/>
                                <ColumnDefinition Width="Auto"/>
                            </Grid.ColumnDefinitions>
                            <TextBlock Grid.Column="0" Text="Activity Log" Foreground="#E5E5E5" FontWeight="SemiBold" FontSize="12" VerticalAlignment="Center"/>
                            <StackPanel Grid.Column="1" Orientation="Horizontal">
                                <Button x:Name="BtnSaveLog" Content="Save Log" Padding="10,2" Margin="0,0,6,0" FontSize="11.5"
                                        Background="#3B3B3B" Foreground="#FFFFFF" BorderBrush="#555555" BorderThickness="1" Cursor="Hand"/>
                                <Button x:Name="BtnClearLog" Content="Clear" Padding="10,2" FontSize="11.5"
                                        Background="#3B3B3B" Foreground="#FFFFFF" BorderBrush="#555555" BorderThickness="1" Cursor="Hand"/>
                            </StackPanel>
                        </Grid>
                    </Border>
                    <TextBox x:Name="TxtLog" Grid.Row="1" IsReadOnly="True" Background="Transparent" Foreground="#9CDCFE"
                             FontFamily="Cascadia Mono, Consolas" FontSize="11.5" BorderThickness="0" Padding="10,6"
                             VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" TextWrapping="NoWrap"/>
                </Grid>
            </Border>
        </Grid>

        <!-- ================================================================ -->
        <!-- BOTTOM STATUS, PROGRESS BAR & SYSTEM ACTIONS                     -->
        <!-- ================================================================ -->
        <Border Grid.Column="0" Grid.ColumnSpan="2" Grid.Row="1" Background="{DynamicResource FooterBg}" BorderBrush="{DynamicResource DividerBrush}" BorderThickness="0,1,0,0" Padding="16,7">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="150"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                <TextBlock x:Name="TxtFooterStatus" Grid.Column="0" VerticalAlignment="Center" Foreground="{DynamicResource TextPrimary}" FontSize="12" Text="Ready." TextTrimming="CharacterEllipsis"/>
                <ProgressBar x:Name="PrgMain" Grid.Column="1" Height="6" Margin="10,0" VerticalAlignment="Center" Visibility="Collapsed" IsIndeterminate="True" Foreground="#0067C0" Background="#33000000" BorderThickness="0"/>
                <StackPanel Grid.Column="2" Orientation="Horizontal">
                    <Button x:Name="BtnRestartExplorer" Content="Restart Explorer" Style="{StaticResource Win11Button}" Padding="12,5"/>
                    <Button x:Name="BtnRebootPC" Content="Restart Computer" Style="{StaticResource Win11WarnButton}" Padding="12,5"/>
                </StackPanel>
            </Grid>
        </Border>
    </Grid>
</Window>
'@

# ==============================================================================
# 5. BUILD WINDOW & BIND CONTROLS
# ==============================================================================
$Reader = New-Object System.Xml.XmlNodeReader $Xaml
$Window = [Windows.Markup.XamlReader]::Load($Reader)

$Controls = @{}
$Xaml.SelectNodes("//*[@*[contains(translate(name(.),'n','N'),'Name')]]") | ForEach-Object {
    $name = $_.Name
    if ($name) { $Controls[$name] = $Window.FindName($name) }
}

# ==============================================================================
# 6. THEME, DWM MICA/ACRYLIC BACKDROP & NAVIGATION
# ==============================================================================
$BrushConv = [System.Windows.Media.BrushConverter]::new()

function Set-WindowBackdrop {
    param([int]$BackdropType = $Script:BackdropCode, [bool]$Dark = $Script:IsDarkMode)
    $Script:BackdropCode = $BackdropType
    $Script:IsDarkMode = $Dark
    try {
        $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper $Window).Handle
        if ($hwnd -ne [IntPtr]::Zero) {
            $hwndSource = [System.Windows.Interop.HwndSource]::FromHwnd($hwnd)
            if ($null -ne $hwndSource -and $null -ne $hwndSource.CompositionTarget) {
                $hwndSource.CompositionTarget.BackgroundColor = [System.Windows.Media.Colors]::Transparent
            }
            $darkInt = if ($Dark) { 1 } else { 0 }
            [Win11DwmBackdrop]::ApplyBackdrop($hwnd, $BackdropType, $darkInt)
        }
    } catch {}
}

function Apply-Theme {
    param([bool]$Dark)
    $Script:IsDarkMode = $Dark
    $res = $Window.Resources
    if ($Dark) {
        $res['CardBg']        = $BrushConv.ConvertFromString('#99262626')
        $res['CardBorder']    = $BrushConv.ConvertFromString('#28FFFFFF')
        $res['SurfaceTint']   = $BrushConv.ConvertFromString('#33141414')
        $res['FooterBg']      = $BrushConv.ConvertFromString('#881C1C1C')
        $res['DividerBrush']  = $BrushConv.ConvertFromString('#22FFFFFF')
        $res['TextPrimary']   = $BrushConv.ConvertFromString('#F3F3F3')
        $res['TextSecondary'] = $BrushConv.ConvertFromString('#BDBDBD')
        $res['BtnBg']         = $BrushConv.ConvertFromString('#B8333333')
        $res['BtnBorder']     = $BrushConv.ConvertFromString('#38FFFFFF')
        $res['BtnHover']      = $BrushConv.ConvertFromString('#CC424242')
        $res['ListBg']        = $BrushConv.ConvertFromString('#881E1E1E')
        $res['NavActiveBg']   = $BrushConv.ConvertFromString('#4060CDFF')
        $res['NavActiveFg']   = $BrushConv.ConvertFromString('#60CDFF')
        $res['NavHoverBg']    = $BrushConv.ConvertFromString('#1FFFFFFF')
        $res['WarnBg']        = $BrushConv.ConvertFromString('#88441818')
        $res['WarnFg']        = $BrushConv.ConvertFromString('#FF99A4')
        $res['WarnBorder']    = $BrushConv.ConvertFromString('#88A33A3A')
        $res['WarnHover']     = $BrushConv.ConvertFromString('#AA5A2020')
    } else {
        $res['CardBg']        = $BrushConv.ConvertFromString('#B8FFFFFF')
        $res['CardBorder']    = $BrushConv.ConvertFromString('#26000000')
        $res['SurfaceTint']   = $BrushConv.ConvertFromString('#30FFFFFF')
        $res['FooterBg']      = $BrushConv.ConvertFromString('#7AFFFFFF')
        $res['DividerBrush']  = $BrushConv.ConvertFromString('#1F000000')
        $res['TextPrimary']   = $BrushConv.ConvertFromString('#1A1A1A')
        $res['TextSecondary'] = $BrushConv.ConvertFromString('#555555')
        $res['BtnBg']         = $BrushConv.ConvertFromString('#E6FFFFFF')
        $res['BtnBorder']     = $BrushConv.ConvertFromString('#30000000')
        $res['BtnHover']      = $BrushConv.ConvertFromString('#FFF5F5F5')
        $res['ListBg']        = $BrushConv.ConvertFromString('#CCFFFFFF')
        $res['NavActiveBg']   = $BrushConv.ConvertFromString('#B8E5F1FB')
        $res['NavActiveFg']   = $BrushConv.ConvertFromString('#005A9E')
        $res['NavHoverBg']    = $BrushConv.ConvertFromString('#22000000')
        $res['WarnBg']        = $BrushConv.ConvertFromString('#E6FFF5F5')
        $res['WarnFg']        = $BrushConv.ConvertFromString('#9B1C1C')
        $res['WarnBorder']    = $BrushConv.ConvertFromString('#E0A5A5')
        $res['WarnHover']     = $BrushConv.ConvertFromString('#FFFDE8E8')
    }
    Set-WindowBackdrop -BackdropType $Script:BackdropCode -Dark $Dark
    Select-NavPage $Script:ActivePage
}

$NavPages = @(
    @{ Btn = 'NavAIO';     Page = 'PageAIO' },
    @{ Btn = 'NavAppx';    Page = 'PageAppx' },
    @{ Btn = 'NavMaint';   Page = 'PageMaint' },
    @{ Btn = 'NavPower';   Page = 'PagePower' },
    @{ Btn = 'NavNVMe';    Page = 'PageNVMe' },
    @{ Btn = 'NavDrivers'; Page = 'PageDrivers' },
    @{ Btn = 'NavGpedit';  Page = 'PageGpedit' },
    @{ Btn = 'NavVirt';    Page = 'PageVirt' },
    @{ Btn = 'NavDash';    Page = 'PageDash' }
)

function Select-NavPage {
    param([string]$TargetPage)
    $Script:ActivePage = $TargetPage
    foreach ($np in $NavPages) {
        $isActive = ($np.Page -eq $TargetPage)
        $Controls[$np.Page].Visibility = if ($isActive) { 'Visible' } else { 'Collapsed' }
        $btn = $Controls[$np.Btn]
        if ($isActive) {
            $btn.Background = $Window.Resources['NavActiveBg']
            $btn.Foreground = $Window.Resources['NavActiveFg']
            $btn.FontWeight = 'SemiBold'
        } else {
            $btn.Background = [System.Windows.Media.Brushes]::Transparent
            $btn.Foreground = $Window.Resources['TextPrimary']
            $btn.FontWeight = 'Normal'
        }
    }
}

foreach ($np in $NavPages) {
    $pageName = $np.Page
    $Controls[$np.Btn].Add_Click({
        Select-NavPage $pageName
        if ($pageName -eq 'PageDash' -and $Controls['TxtHwSummary'].Text -like 'Click*') { Update-DashboardUI }
    }.GetNewClosure())
}

function Refresh-UI {
    $Window.Dispatcher.Invoke([Action]{}, [System.Windows.Threading.DispatcherPriority]::Background)
}

function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO","OK","WARN","ERROR")][string]$Level = "INFO"
    )
    $ts = Get-Date -Format "HH:mm:ss"
    $Controls['TxtLog'].AppendText("[$ts] [$Level] $Message`r`n")
    $Controls['TxtLog'].ScrollToEnd()
    $Controls['TxtFooterStatus'].Text = $Message
    Refresh-UI
}

function Set-BusyState {
    param([bool]$Busy, [string]$StatusText = "Ready.")
    $Window.Cursor = if ($Busy) { [System.Windows.Input.Cursors]::Wait } else { [System.Windows.Input.Cursors]::Arrow }
    $Controls['PrgMain'].Visibility = if ($Busy) { 'Visible' } else { 'Collapsed' }
    $buttons = @(
        'BtnApplyAIO','BtnRevertAIO','BtnNvmeEnable','BtnNvmeDisable','BtnNvmeRefresh',
        'BtnBackupDrivers','BtnRestoreDrivers','BtnGpeditEnable','BtnGpeditRemove',
        'BtnVirtRefresh','BtnDisableSecVirt','BtnEnableSecVirt','BtnEnableHyperV','BtnDisableHyperV',
        'BtnAppxScan','BtnAppxRemove','BtnRunCleaner','BtnRunSFC','BtnRunDISMHealth','BtnRunDISMCleanup',
        'BtnDnsCloudflare','BtnDnsGoogle','BtnDnsQuad9','BtnDnsAuto','BtnFlushDns','BtnResetNet',
        'BtnUltimatePerf','BtnHiberOff','BtnHiberOn','BtnFastBootOff','BtnFastBootOn',
        'BtnBlockWUDrivers','BtnAllowWUDrivers','BtnPauseWU','BtnResumeWU'
    )
    foreach ($btnName in $buttons) {
        if ($Controls[$btnName]) { $Controls[$btnName].IsEnabled = -not $Busy }
    }
    $Controls['TxtFooterStatus'].Text = $StatusText
    Refresh-UI
}

# Non-Blocking Async External Process Runner (keeps WPF window smooth & draggable!)
function Invoke-AsyncCommand {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [switch]$LogAllLines
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    $queue = New-Object 'System.Collections.Concurrent.ConcurrentQueue[string]'
    $outHandler = [System.Diagnostics.DataReceivedEventHandler]{
        param($s, $e)
        if ($e.Data) { $queue.Enqueue($e.Data) }
    }
    $proc.add_OutputDataReceived($outHandler)
    $proc.add_ErrorDataReceived($outHandler)

    $proc.Start() | Out-Null
    $proc.BeginOutputReadLine()
    $proc.BeginErrorReadLine()

    $line = $null
    while (-not $proc.HasExited) {
        while ($queue.TryDequeue([ref]$line)) {
            $clean = $line.Replace("`0", "").Trim()
            if ($clean -and ($LogAllLines -or $clean -match "100%|%|successfully|Error|Failed|Exporting|Adding|Verification|Windows Resource|completed|restarted|found")) {
                Write-Log $clean
            }
        }
        Refresh-UI
        Start-Sleep -Milliseconds 50
    }
    $proc.WaitForExit()
    while ($queue.TryDequeue([ref]$line)) {
        $clean = $line.Replace("`0", "").Trim()
        if ($clean -and ($LogAllLines -or $clean -match "100%|%|successfully|Error|Failed|Exporting|Adding|Verification|Windows Resource|completed|restarted|found")) {
            Write-Log $clean
        }
    }
    return $proc.ExitCode
}

# ==============================================================================
# 7. FAST IN-PROCESS .NET REGISTRY ENGINE
# ==============================================================================
function Get-RegRoot {
    param([string]$Hive)
    switch ($Hive.ToUpper()) {
        "HKLM"               { return [Microsoft.Win32.Registry]::LocalMachine }
        "HKEY_LOCAL_MACHINE" { return [Microsoft.Win32.Registry]::LocalMachine }
        "HKCU"               { return [Microsoft.Win32.Registry]::CurrentUser }
        "HKEY_CURRENT_USER"  { return [Microsoft.Win32.Registry]::CurrentUser }
        "HKCR"               { return [Microsoft.Win32.Registry]::ClassesRoot }
        "HKEY_CLASSES_ROOT"  { return [Microsoft.Win32.Registry]::ClassesRoot }
        default              { return $null }
    }
}

function Reg-Get {
    param([string]$Key, [string]$ValueName = "")
    try {
        $idx = $Key.IndexOf('\')
        if ($idx -lt 1) { return $null }
        $root = Get-RegRoot $Key.Substring(0, $idx)
        if ($null -eq $root) { return $null }
        $rk = $root.OpenSubKey($Key.Substring($idx + 1), $false)
        if ($null -eq $rk) { return $null }
        try { return $rk.GetValue($ValueName, $null) }
        finally { $rk.Close() }
    } catch { return $null }
}

function Reg-Add {
    param(
        [string]$Key,
        [string]$ValueName = "",
        [string]$Type = "REG_DWORD",
        [string]$Data = "0",
        [switch]$DefaultValue
    )
    try {
        $idx = $Key.IndexOf('\')
        if ($idx -lt 1) { return }
        $root = Get-RegRoot $Key.Substring(0, $idx)
        if ($null -eq $root) { return }
        $rk = $root.CreateSubKey($Key.Substring($idx + 1), $true)
        if ($null -eq $rk) { return }
        try {
            $name = if ($DefaultValue) { "" } else { $ValueName }
            switch ($Type.ToUpper()) {
                "REG_DWORD"     { $rk.SetValue($name, [int]$Data, [Microsoft.Win32.RegistryValueKind]::DWord) }
                "REG_SZ"        { $rk.SetValue($name, [string]$Data, [Microsoft.Win32.RegistryValueKind]::String) }
                "REG_EXPAND_SZ" { $rk.SetValue($name, [string]$Data, [Microsoft.Win32.RegistryValueKind]::ExpandString) }
                "REG_BINARY"    {
                    $bytes = New-Object byte[] ($Data.Length / 2)
                    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Data.Substring($i * 2, 2), 16) }
                    $rk.SetValue($name, $bytes, [Microsoft.Win32.RegistryValueKind]::Binary)
                }
                "REG_NONE"      { $rk.SetValue($name, [byte[]]@(), [Microsoft.Win32.RegistryValueKind]::None) }
            }
        } finally { $rk.Close() }
    } catch {}
}

function Reg-Del {
    param([string]$Key, [string]$ValueName = "", [switch]$DefaultValue)
    try {
        $idx = $Key.IndexOf('\')
        if ($idx -lt 1) { return }
        $root = Get-RegRoot $Key.Substring(0, $idx)
        if ($null -eq $root) { return }
        $subKey = $Key.Substring($idx + 1)
        if ($DefaultValue -or $ValueName -ne "") {
            $rk = $root.OpenSubKey($subKey, $true)
            if ($null -ne $rk) {
                try { $rk.DeleteValue($(if ($DefaultValue) { "" } else { $ValueName }), $false) }
                finally { $rk.Close() }
            }
        } else {
            $root.DeleteSubKeyTree($subKey, $false)
        }
    } catch {}
}

function Get-WindowsEditionId {
    $v = Reg-Get "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID"
    if ($v) { return $v } else { return "Unknown" }
}

function Get-WindowsBuildNumber {
    $v = Reg-Get "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentBuildNumber"
    if ($v) { return [int]$v } else { return 0 }
}

function Is-HomeEdition {
    param([string]$EditionId)
    return @("Core", "CoreSingleLanguage", "CoreCountrySpecific") -contains $EditionId
}

# ==============================================================================
# 8. MODULE 1: AIO TWEAKS (APPLY, REVERT & LIVE STATUS BADGES)
# ==============================================================================
function Set-Badge {
    param([string]$BorderName, [string]$TextName, [int]$Hits, [int]$Total)
    $b = $Controls[$BorderName]
    $t = $Controls[$TextName]
    if ($Hits -eq $Total) {
        $t.Text = "APPLIED"
        $t.Foreground = $BrushConv.ConvertFromString('#0F5132')
        $b.Background = $BrushConv.ConvertFromString('#D1E7DD')
    } elseif ($Hits -eq 0) {
        $t.Text = "DEFAULT"
        $t.Foreground = $BrushConv.ConvertFromString('#495057')
        $b.Background = $BrushConv.ConvertFromString('#E9ECEF')
    } else {
        $t.Text = "PARTIAL"
        $t.Foreground = $BrushConv.ConvertFromString('#664D03')
        $b.Background = $BrushConv.ConvertFromString('#FFF3CD')
    }
}

function Update-AIOStatusBadges {
    # 1. Bloat & Start
    $h = 0
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\OneDrive" "KFMBlockOptIn") -eq 1) { $h++ }
    if ((Reg-Get "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager" "SilentInstalledAppsEnabled") -eq 0) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Communications" "ConfigureChatAutoInstall") -eq 0) { $h++ }
    Set-Badge 'BdgBloatStart' 'TxtBdgBloatStart' $h 3

    # 2. AI & Edge
    $h = 0
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" "TurnOffWindowsCopilot") -eq 1) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\AI" "DisableAIDataAnalysis") -eq 1) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Edge" "HubsSidebarEnabled") -eq 0) { $h++ }
    Set-Badge 'BdgAiEdge' 'TxtBdgAiEdge' $h 3

    # 3. Widgets
    $h = 0
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Dsh" "AllowNewsAndInterests") -eq 0) { $h++ }
    if ((Reg-Get "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" "ShellFeedsEnabled") -eq 0) { $h++ }
    Set-Badge 'BdgWidgets' 'TxtBdgWidgets' $h 2

    # 4. Privacy & Telemetry
    $h = 0
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "AllowTelemetry") -eq 0) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo" "DisabledByGroupPolicy") -eq 1) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" "Disabled") -eq 1) { $h++ }
    Set-Badge 'BdgPrivacy' 'TxtBdgPrivacy' $h 3

    # 5. Performance & Gaming
    $h = 0
    if ((Reg-Get "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" "SystemResponsiveness") -eq 0) { $h++ }
    if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR" "AllowGameDVR") -eq 0) { $h++ }
    if ((Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\BitLocker" "PreventDeviceEncryption") -eq 1) { $h++ }
    Set-Badge 'BdgPerfGaming' 'TxtBdgPerfGaming' $h 3

    # 6. Explorer & Classic UI
    $h = 0
    if ((Reg-Get "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt") -eq 0) { $h++ }
    if ((Reg-Get "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "LaunchTo") -eq 1) { $h++ }
    if ((Reg-Get "HKCR\*\shell\Copy as Path\command" "")) { $h++ }
    Set-Badge 'BdgClassicUI' 'TxtBdgClassicUI' $h 3
}

function Apply-BloatStart {
    Write-Log "Applying Bloatware, Start Menu & OneDrive tweaks..."
    Reg-Del "HKLM\SOFTWARE\Microsoft\WindowsUpdate\Orchestrator\UScheduler_Oobe\DevHomeUpdate"
    Reg-Del "HKLM\SOFTWARE\Microsoft\WindowsUpdate\Orchestrator\UScheduler_Oobe\OutlookUpdate"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Communications" "ConfigureChatAutoInstall" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Chat" "ChatIcon" "REG_DWORD" "3"

    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins" "REG_SZ" '{"pinnedList": []}'
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins_ProviderSet" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins_WinningProvider" "REG_SZ" "B5292708-1619-419B-9923-E5D9F3925E71"
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\providers\B5292708-1619-419B-9923-E5D9F3925E71\default\Device\Start" "ConfigureStartPins" "REG_SZ" '{"pinnedList": []}'
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\providers\B5292708-1619-419B-9923-E5D9F3925E71\default\Device\Start" "ConfigureStartPins_LastWrite" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Education" "IsEducationEnvironment" "REG_DWORD" "1"

    foreach ($v in @("DisableWindowsConsumerFeatures","DisableConsumerAccountStateContent","DisableCloudOptimizedContent","DisableWindowsSpotlightOnLockScreen","DisableWindowsSpotlightActiveUser")) {
        Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" $v "REG_DWORD" "0"
    }

    $cdm = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    $cdmValues = @(
        "ContentDeliveryAllowed","FeatureManagementEnabled","OEMPreInstalledAppsEnabled",
        "PreInstalledAppsEnabled","PreInstalledAppsEverEnabled","SilentInstalledAppsEnabled",
        "RotatingLockScreenEnabled","RotatingLockScreenOverlayEnabled","SoftLandingEnabled",
        "SubscribedContentEnabled","SubscribedContent-310093Enabled","SubscribedContent-338387Enabled",
        "SubscribedContent-338388Enabled","SubscribedContent-338389Enabled","SubscribedContent-338393Enabled",
        "SubscribedContent-353698Enabled","SubscribedContent-353694Enabled","SubscribedContent-353696Enabled",
        "SystemPaneSuggestionsEnabled"
    )
    foreach ($v in $cdmValues) { Reg-Add $cdm $v "REG_DWORD" "0" }
    Reg-Del "$cdm\Subscriptions"
    Reg-Del "$cdm\SuggestedApps"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "EnableCdp" "REG_DWORD" "1"

    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_IrisRecommendations" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\SystemSettings\AccountNotifications" "EnableAccountNotifications" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\UserProfileEngagement" "ScoobeSystemSettingEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.Suggested" "Enabled" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Mobility" "OptedIn" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_AccountNotifications" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.BackupReminder" "Enabled" "REG_DWORD" "0"

    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\OneDrive" "KFMBlockOptIn" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\OneDrive" "DisableFileSyncNGSC" "REG_DWORD" "1"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "OneDriveSetup"
    Reg-Del "HKEY_CLASSES_ROOT\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree"
    Reg-Del "HKEY_CLASSES_ROOT\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree"

    try {
        Get-AppxPackage -AllUsers -PackageTypeFilter Bundle -Name '*Windows.DevHome*' -ErrorAction SilentlyContinue |
            Remove-AppxPackage -AllUsers -ErrorAction SilentlyContinue
    } catch {}
    Write-Log "Bloatware, Start Menu & OneDrive tweaks applied." "OK"
}

function Revert-BloatStart {
    Write-Log "Reverting Bloatware, Start Menu & OneDrive defaults..."
    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Communications" "ConfigureChatAutoInstall"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Chat" "ChatIcon"

    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins"
    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins_ProviderSet"
    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Start" "ConfigureStartPins_WinningProvider"
    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\providers\B5292708-1619-419B-9923-E5D9F3925E71\default\Device\Start" "ConfigureStartPins"
    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\providers\B5292708-1619-419B-9923-E5D9F3925E71\default\Device\Start" "ConfigureStartPins_LastWrite"
    Reg-Del "HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Education" "IsEducationEnvironment"

    foreach ($v in @("DisableWindowsConsumerFeatures","DisableConsumerAccountStateContent","DisableCloudOptimizedContent","DisableWindowsSpotlightOnLockScreen","DisableWindowsSpotlightActiveUser")) {
        Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent" $v
    }

    $cdm = "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    $cdmValues = @(
        "ContentDeliveryAllowed","FeatureManagementEnabled","OEMPreInstalledAppsEnabled",
        "PreInstalledAppsEnabled","PreInstalledAppsEverEnabled","SilentInstalledAppsEnabled",
        "RotatingLockScreenEnabled","RotatingLockScreenOverlayEnabled","SoftLandingEnabled",
        "SubscribedContentEnabled","SubscribedContent-310093Enabled","SubscribedContent-338387Enabled",
        "SubscribedContent-338388Enabled","SubscribedContent-338389Enabled","SubscribedContent-338393Enabled",
        "SubscribedContent-353698Enabled","SubscribedContent-353694Enabled","SubscribedContent-353696Enabled",
        "SystemPaneSuggestionsEnabled"
    )
    foreach ($v in $cdmValues) { Reg-Add $cdm $v "REG_DWORD" "1" }
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "EnableCdp"

    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_IrisRecommendations" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\SystemSettings\AccountNotifications" "EnableAccountNotifications" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\UserProfileEngagement" "ScoobeSystemSettingEnabled" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.Suggested" "Enabled" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Mobility" "OptedIn" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_AccountNotifications" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings\Windows.SystemToast.BackupReminder" "Enabled" "REG_DWORD" "1"

    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\OneDrive" "KFMBlockOptIn"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\OneDrive" "DisableFileSyncNGSC"
    Reg-Add "HKEY_CLASSES_ROOT\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree" "REG_DWORD" "1"
    Reg-Add "HKEY_CLASSES_ROOT\Wow6432Node\CLSID\{018D5C66-4533-4307-9B53-224DE2ED1FE6}" "System.IsPinnedToNameSpaceTree" "REG_DWORD" "1"
    Write-Log "Bloatware, Start Menu & OneDrive defaults restored." "OK"
}

function Apply-AiEdge {
    Write-Log "Disabling AI, Copilot, Recall & Edge bloat..."
    $edge = "HKLM\SOFTWARE\Policies\Microsoft\Edge"
    $edgeZero = @(
        "CopilotCDPPageContext","CopilotPageContext","HubsSidebarEnabled","EdgeEntraCopilotPageContext",
        "EdgeHistoryAISearchEnabled","ComposeInlineEnabled","NewTabPageBingChatEnabled",
        "EnableExperimentalAI","EnableAIGeneratedThemes","NewTabPageContentEnabled",
        "EdgeShoppingAssistantEnabled","TabServicesEnabled","AlternateErrorPagesEnabled",
        "UserFeedbackAllowed","ShowRecommendationsEnabled","WalletDonationEnabled",
        "PersonalizationReportingEnabled","DiagnosticData"
    )
    foreach ($v in $edgeZero) { Reg-Add $edge $v "REG_DWORD" "0" }
    Reg-Add $edge "GenAILocalFoundationalModelSettings" "REG_DWORD" "1"
    Reg-Add $edge "NewTabPageHideDefaultTopSites" "REG_DWORD" "1"
    Reg-Add $edge "NewTabPageAllowedBackgroundTypes" "REG_DWORD" "3"

    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" "TurnOffWindowsCopilot" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot" "TurnOffWindowsCopilot" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "ShowCopilotButton" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\WindowsNotepad" "DisableAIFeatures" "REG_DWORD" "1"
    foreach ($p in @("DisableCocreator","DisableGenerativeFill","DisableImageCreator","DisableGenerativeErase","DisableRemoveBackground")) {
        Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint" $p "REG_DWORD" "1"
    }
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\AI" "DisableAIDataAnalysis" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "DisableDeviceInsights" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer" "DisableSearchSuggestions" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Policies\Microsoft\Windows\Explorer" "DisableSearchBoxSuggestions" "REG_DWORD" "1"
    Write-Log "AI, Copilot, Recall & Edge cleanup applied." "OK"
}

function Revert-AiEdge {
    Write-Log "Reverting AI, Copilot, Recall & Edge policies..."
    $edge = "HKLM\SOFTWARE\Policies\Microsoft\Edge"
    $edgeAll = @(
        "CopilotCDPPageContext","CopilotPageContext","HubsSidebarEnabled","EdgeEntraCopilotPageContext",
        "EdgeHistoryAISearchEnabled","ComposeInlineEnabled","GenAILocalFoundationalModelSettings",
        "NewTabPageBingChatEnabled","EnableExperimentalAI","EnableAIGeneratedThemes",
        "NewTabPageContentEnabled","NewTabPageHideDefaultTopSites","EdgeShoppingAssistantEnabled",
        "TabServicesEnabled","AlternateErrorPagesEnabled","UserFeedbackAllowed",
        "ShowRecommendationsEnabled","WalletDonationEnabled","PersonalizationReportingEnabled",
        "DiagnosticData","NewTabPageAllowedBackgroundTypes"
    )
    foreach ($v in $edgeAll) { Reg-Del $edge $v }

    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" "TurnOffWindowsCopilot"
    Reg-Del "HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot" "TurnOffWindowsCopilot"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "ShowCopilotButton" "REG_DWORD" "1"
    Reg-Del "HKLM\SOFTWARE\Policies\WindowsNotepad" "DisableAIFeatures"
    foreach ($p in @("DisableCocreator","DisableGenerativeFill","DisableImageCreator","DisableGenerativeErase","DisableRemoveBackground")) {
        Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Paint" $p
    }
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\AI" "DisableAIDataAnalysis"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "DisableDeviceInsights"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer" "DisableSearchSuggestions"
    Reg-Del "HKCU\Software\Policies\Microsoft\Windows\Explorer" "DisableSearchBoxSuggestions"
    Write-Log "AI, Copilot, Recall & Edge defaults restored." "OK"
}

function Apply-Widgets {
    Write-Log "Disabling Widgets, News & Feeds..."
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Dsh" "AllowNewsAndInterests" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" "EnableFeeds" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" "ShellFeedsTaskbarViewMode" "REG_DWORD" "2"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" "ShellFeedsEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" "EnableFeeds" "REG_DWORD" "0"
    Write-Log "Widgets, News & Feeds disabled." "OK"
}

function Revert-Widgets {
    Write-Log "Restoring Widgets, News & Feeds defaults..."
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Dsh" "AllowNewsAndInterests"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" "EnableFeeds"
    Reg-Add "HKLM\SOFTWARE\Microsoft\PolicyManager\default\NewsAndInterests\AllowNewsAndInterests" "value" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" "ShellFeedsTaskbarViewMode" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feeds" "ShellFeedsEnabled" "REG_DWORD" "1"
    Reg-Del "HKCU\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds" "EnableFeeds"
    Write-Log "Widgets, News & Feeds restored." "OK"
}

function Apply-Privacy {
    Write-Log "Applying Privacy, Telemetry & Services hardening..."
    Reg-Add "HKLM\Software\Policies\Microsoft\Windows\Windows Search" "AllowCortana" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "EnableActivityFeed" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "PublishUserActivities" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "UploadUserActivities" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" "AllowTelemetry" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "AllowTelemetry" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "DoNotShowFeedbackNotifications" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo" "DisabledByGroupPolicy" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" "Disabled" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" "Value" "REG_SZ" "Deny"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}" "SensorPermissionState" "REG_DWORD" "0"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration" "Status" "REG_DWORD" "0"
    Reg-Add "HKLM\SYSTEM\Maps" "AutoUpdateEnabled" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked" "{FDADFEE3-02D1-4E7C-A511-380F4C98D73B}" "REG_SZ" ""

    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AppDiagnostics" "AppDiagnosticsEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent" "DisableTailoredExperiencesWithDiagnosticData" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "ShowSyncProviderNotifications" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" "Enabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\InputPersonalization\TrainedDataStore" "HarvestContacts" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" "LocationServicesEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Personalization\Settings" "AcceptedPrivacyPolicy" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\InputPersonalization" "RestrictImplicitTextCollection" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\InputPersonalization" "RestrictImplicitInkCollection" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feedback" "AutoSample" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feedback" "ServiceEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\Control Panel\International\User Profile" "HttpAcceptLanguageOptOut" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Maps" "AutoDownload" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy" "TailoredExperiencesWithDiagnosticDataEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy" "IsMiEnabled" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy" "HasAccepted" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Input\TIPC" "Enabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Siuf\Rules" "NumberOfSIUFInPeriod" "REG_DWORD" "0"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Siuf\Rules" "PeriodInNanoSeconds"

    try { Set-ExecutionPolicy RemoteSigned -Force -ErrorAction SilentlyContinue } catch {}
    foreach ($svc in @('DiagTrack','diagsvc','DPS','MapsBroker','WerSvc','WSAIFabricSvc')) {
        Set-Service -Name $svc -StartupType Disabled -ErrorAction SilentlyContinue
    }
    foreach ($svc in @('WdiServiceHost','WdiSystemHost')) {
        Set-Service -Name $svc -StartupType Manual -ErrorAction SilentlyContinue
    }

    $taskGuids = @(
        "{0600DD45-FAF2-4131-A006-0B17509B9F78}",
        "{4738DE7A-BCC1-4E2D-B1B0-CADB044BFA81}",
        "{6FAC31FA-4A85-4E64-BFD5-2154FF4594B3}",
        "{FC931F16-B50A-472E-B061-B6F79A71EF59}",
        "{0671EB05-7D95-4153-A32B-1426B9FE61DB}",
        "{E3176A65-4E44-4ED3-AA73-3283660ACB9C}"
    )
    foreach ($g in $taskGuids) { Reg-Del "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$g" }
    Write-Log "Privacy, Telemetry & Services hardening applied." "OK"
}

function Revert-Privacy {
    Write-Log "Restoring Privacy, Telemetry & Services defaults..."
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search" "AllowCortana"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "EnableActivityFeed"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "PublishUserActivities"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" "UploadUserActivities"
    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection" "AllowTelemetry"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "AllowTelemetry"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "DoNotShowFeedbackNotifications"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo" "DisabledByGroupPolicy"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting" "Disabled" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location" "Value" "REG_SZ" "Allow"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Sensor\Overrides\{BFA794E4-F964-4FDB-90F6-51056BFE4B44}" "SensorPermissionState" "REG_DWORD" "1"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Services\lfsvc\Service\Configuration" "Status" "REG_DWORD" "1"
    Reg-Add "HKLM\SYSTEM\Maps" "AutoUpdateEnabled" "REG_DWORD" "1"
    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked" "{FDADFEE3-02D1-4E7C-A511-380F4C98D73B}"

    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications" "GlobalUserDisabled" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AppDiagnostics" "AppDiagnosticsEnabled" "REG_DWORD" "1"
    Reg-Del "HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent" "DisableTailoredExperiencesWithDiagnosticData"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "ShowSyncProviderNotifications" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo" "Enabled" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\InputPersonalization\TrainedDataStore" "HarvestContacts" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy" "LocationServicesEnabled" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Personalization\Settings" "AcceptedPrivacyPolicy" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\InputPersonalization" "RestrictImplicitTextCollection" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\InputPersonalization" "RestrictImplicitInkCollection" "REG_DWORD" "0"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feedback" "AutoSample"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Feedback" "ServiceEnabled"
    Reg-Add "HKCU\Control Panel\International\User Profile" "HttpAcceptLanguageOptOut" "REG_DWORD" "0"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Maps" "AutoDownload"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy" "TailoredExperiencesWithDiagnosticDataEnabled" "REG_DWORD" "1"
    Reg-Del "HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy" "IsMiEnabled"
    Reg-Add "HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy" "HasAccepted" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Input\TIPC" "Enabled" "REG_DWORD" "1"
    Reg-Del "HKCU\SOFTWARE\Microsoft\Siuf\Rules" "NumberOfSIUFInPeriod"

    try { Set-ExecutionPolicy Restricted -Force -ErrorAction SilentlyContinue } catch {}
    Set-Service -Name 'DiagTrack' -StartupType Automatic -ErrorAction SilentlyContinue
    Set-Service -Name 'diagsvc' -StartupType Manual -ErrorAction SilentlyContinue
    Set-Service -Name 'DPS' -StartupType Automatic -ErrorAction SilentlyContinue
    Set-Service -Name 'WdiServiceHost' -StartupType Manual -ErrorAction SilentlyContinue
    Set-Service -Name 'WdiSystemHost' -StartupType Manual -ErrorAction SilentlyContinue
    & sc.exe config MapsBroker start= delayed-auto 2>&1 | Out-Null
    Set-Service -Name 'WerSvc' -StartupType Manual -ErrorAction SilentlyContinue
    Set-Service -Name 'WSAIFabricSvc' -StartupType Manual -ErrorAction SilentlyContinue
    Write-Log "Privacy, Telemetry & Services restored (run 'sfc /scannow' if you need deleted TaskCache entries rebuilt)." "OK"
}

function Apply-PerfGaming {
    Write-Log "Applying Performance, Gaming, Security & Hardware fixes..."
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\BitLocker" "PreventDeviceEncryption" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\EnhancedStorageDevices" "TCGSecurityActivationDisabled" "REG_DWORD" "1"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity" "REG_DWORD" "0"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "RequirePlatformSecurityFeatures" "REG_DWORD" "0"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LsaCfgFlags" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" "LsaCfgFlags" "REG_DWORD" "0"
    & bcdedit.exe /set hypervisorlaunchtype auto 2>&1 | Out-Null

    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" "DODownloadMode" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching" "SearchOrderConfig" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" "SystemResponsiveness" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" "NetworkThrottlingIndex" "REG_DWORD" "10"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" "REG_DWORD" "0"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "IRPStackSize" "REG_DWORD" "30"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "GPU Priority" "REG_DWORD" "8"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "Priority" "REG_DWORD" "6"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "Scheduling Category" "REG_SZ" "High"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy" "01" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR" "AllowGameDVR" "REG_DWORD" "0"

    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_FSEBehavior" "REG_DWORD" "2"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_Enabled" "REG_DWORD" "0"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_DXGIHonorFSEWindowsCompatible" "REG_DWORD" "1"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_HonorUserFSEBehaviorMode" "REG_DWORD" "1"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_EFSEFeatureFlags" "REG_DWORD" "0"

    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "HideSCAMeetNow" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ImmersiveShell" "TabletMode" "REG_DWORD" "0"
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace" "AllowWindowsInkWorkspace" "REG_DWORD" "0"
    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\DelegateFolders\{F5FB2C77-0E2F-4A16-A381-3E560C68BC83}"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Bluetooth\Audio\AVRCP\CT" "DisableAbsoluteVolume" "REG_DWORD" "1"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\usbflags\18D1D00D0100" "osvc" "REG_BINARY" "0000"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\usbflags\18D1D00D0100" "SkipContainerIdQuery" "REG_BINARY" "01000000"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\usbflags\18D1D00D0100" "SkipBOSDescriptorQuery" "REG_BINARY" "01000000"
    Reg-Add "HKCU\Control Panel\Desktop" "JPEGImportQuality" "REG_DWORD" "100"
    & fsutil.exe behavior set disableLastAccess 1 2>&1 | Out-Null
    Write-Log "Performance, Gaming, Security & Hardware fixes applied." "OK"
}

function Revert-PerfGaming {
    Write-Log "Restoring Performance, Gaming, Security & Hardware defaults..."
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Control\BitLocker" "PreventDeviceEncryption"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\EnhancedStorageDevices" "TCGSecurityActivationDisabled"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity" "REG_DWORD" "1"
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "RequirePlatformSecurityFeatures"
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LsaCfgFlags"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" "LsaCfgFlags"
    & bcdedit.exe /set hypervisorlaunchtype auto 2>&1 | Out-Null

    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DeliveryOptimization\Config" "DODownloadMode" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\DriverSearching" "SearchOrderConfig" "REG_DWORD" "1"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" "SystemResponsiveness" "REG_DWORD" "20"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile" "NetworkThrottlingIndex" "REG_DWORD" "10"
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown" "REG_DWORD" "0"
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" "IRPStackSize"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "GPU Priority" "REG_DWORD" "8"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "Priority" "REG_DWORD" "2"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\Tasks\Games" "Scheduling Category" "REG_SZ" "Medium"
    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\StorageSense\Parameters\StoragePolicy" "01"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR" "AllowGameDVR"

    Reg-Del "HKCU\System\GameConfigStore" "GameDVR_FSEBehavior"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_Enabled" "REG_DWORD" "1"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_DXGIHonorFSEWindowsCompatible" "REG_DWORD" "0"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_HonorUserFSEBehaviorMode" "REG_DWORD" "0"
    Reg-Add "HKCU\System\GameConfigStore" "GameDVR_EFSEFeatureFlags" "REG_DWORD" "0"

    Reg-Del "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" "HideSCAMeetNow"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ImmersiveShell" "TabletMode" "REG_DWORD" "0"
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace" "AllowWindowsInkWorkspace"
    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace\DelegateFolders\{F5FB2C77-0E2F-4A16-A381-3E560C68BC83}" "" "REG_SZ" "Removable Drives" -DefaultValue
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Control\Bluetooth\Audio\AVRCP\CT" "DisableAbsoluteVolume"
    Reg-Del "HKLM\SYSTEM\CurrentControlSet\Control\usbflags\18D1D00D0100"
    Reg-Del "HKCU\Control Panel\Desktop" "JPEGImportQuality"
    & fsutil.exe behavior set disableLastAccess 2 2>&1 | Out-Null
    Write-Log "Performance, Gaming, Security & Hardware defaults restored." "OK"
}

function Apply-ClassicUI {
    Write-Log "Applying Explorer UX, Classic Context Menus & Photo Viewer..."
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\OperationStatusManager" "EnthusiastMode" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "LaunchTo" "REG_DWORD" "1"
    Reg-Add "HKCU\Control Panel\Desktop" "AutoEndTasks" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "TaskbarDeveloperSettings" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "TaskbarEndTask" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_Layout" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_TrackDocs" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_TrackProgs" "REG_DWORD" "1"

    foreach ($base in @("HKCR\Directory\Background\shell\askvgcmd","HKCR\Directory\shell\askvgcmd","HKCR\Drive\shell\askvgcmd")) {
        Reg-Add $base "" "REG_SZ" "@shell32.dll,-8506" -DefaultValue
        Reg-Add $base "Extended" "REG_SZ" ""
        Reg-Add $base "NoWorkingDirectory" "REG_SZ" ""
        Reg-Add "$base\command" "" "REG_SZ" 'cmd.exe /s /k pushd "%V"' -DefaultValue
    }

    Reg-Add "HKCR\*\shell\Copy as Path\command" "" "REG_SZ" 'cmd.exe /c echo "%1"|clip' -DefaultValue
    Reg-Add "HKCR\Directory\shell\Copy as Path\command" "" "REG_SZ" 'cmd.exe /c echo "%1"|clip' -DefaultValue

    Reg-Add "HKCR\Applications\photoviewer.dll\shell\open" "MuiVerb" "REG_SZ" "@photoviewer.dll,-3043"
    Reg-Add "HKCR\Applications\photoviewer.dll\shell\open\command" "" "REG_EXPAND_SZ" '%SystemRoot%\System32\rundll32.exe "%ProgramFiles%\Windows Photo Viewer\PhotoViewer.dll", ImageView_Fullscreen %1' -DefaultValue
    Reg-Add "HKCR\Applications\photoviewer.dll\shell\open\DropTarget" "Clsid" "REG_SZ" "{FFE2A43C-56B9-4bf5-9A79-CC6D4285608A}"

    foreach ($ext in $PhotoViewerExts) {
        Reg-Add "HKCU\SOFTWARE\Classes\$ext" "" "REG_SZ" "PhotoViewer.FileAssoc.Tiff" -DefaultValue
        Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$ext\OpenWithProgids" "PhotoViewer.FileAssoc.Tiff" "REG_NONE"
    }
    Write-Log "Explorer UX, Classic Context Menus & Photo Viewer applied." "OK"
}

function Revert-ClassicUI {
    Write-Log "Reverting Explorer UX, Classic Context Menus & Photo Viewer..."
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "TaskbarAl" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\OperationStatusManager" "EnthusiastMode" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "LaunchTo" "REG_DWORD" "2"
    Reg-Del "HKCU\Control Panel\Desktop" "AutoEndTasks"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "TaskbarDeveloperSettings" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "TaskbarEndTask" "REG_DWORD" "0"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "HideFileExt" "REG_DWORD" "1"
    Reg-Add "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_Layout" "REG_DWORD" "0"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_TrackDocs" "REG_DWORD" "1"
    Reg-Add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced" "Start_TrackProgs" "REG_DWORD" "1"

    Reg-Del "HKCR\Directory\Background\shell\askvgcmd"
    Reg-Del "HKCR\Directory\shell\askvgcmd"
    Reg-Del "HKCR\Drive\shell\askvgcmd"
    Reg-Del "HKCR\*\shell\Copy as Path"
    Reg-Del "HKCR\Directory\shell\Copy as Path"
    Reg-Del "HKCR\Applications\photoviewer.dll\shell\open"

    foreach ($ext in $PhotoViewerExts) {
        Reg-Del "HKCU\SOFTWARE\Classes\$ext" -DefaultValue
        Reg-Del "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$ext\OpenWithProgids" "PhotoViewer.FileAssoc.Tiff"
    }
    Write-Log "Explorer UX, Classic Context Menus & Photo Viewer defaults restored." "OK"
}

# ==============================================================================
# 9. MODULE 2: APPX BLOATWARE MANAGER
# ==============================================================================
function Render-AppxList {
    param([string]$Filter = "")
    $Controls['LstAppx'].Items.Clear()
    $shown = 0
    foreach ($entry in $Script:AllAppxItems) {
        if ($Filter -and ($entry.Name -notlike "*$Filter*")) { continue }
        $Controls['LstAppx'].Items.Add($entry.CheckBox) | Out-Null
        $shown++
    }
    $Controls['TxtAppxCount'].Text = "Showing $shown of $($Script:AllAppxItems.Count) removable packages."
}

function Scan-AppxPackages {
    Set-BusyState $true "Scanning installed Appx packages..."
    Write-Log "Scanning installed Appx packages..."
    $Script:AllAppxItems = @()
    $skip = 'VCLibs|NET\.Native|UI\.Xaml|WindowsStore|StorePurchaseApp|DesktopAppInstaller|WebExperience|HEIF|VP9|AV1|Webp|ShellExperience|StartMenu|SecHealthUI|LockApp|AAD\.Broker|AccountsControl|BioEnrollment|CredDialog|ECApp|FileExplorer|AssignedAccess|AsyncTextService'
    try {
        $pkgs = Get-AppxPackage | Where-Object {
            -not $_.IsFramework -and -not $_.NonRemovable -and ($_.Name -notmatch $skip)
        } | Sort-Object Name -Unique

        foreach ($p in $pkgs) {
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.Content = "$($p.Name)  (v$($p.Version))"
            $cb.Tag = $p.PackageFullName
            $cb.Margin = "4,3"
            $cb.SetResourceReference([System.Windows.Controls.Control]::ForegroundProperty, "TextPrimary")
            $Script:AllAppxItems += [PSCustomObject]@{ Name = $p.Name; FullName = $p.PackageFullName; CheckBox = $cb }
        }
        Render-AppxList $Controls['TxtAppxSearch'].Text
        Write-Log "Found $($Script:AllAppxItems.Count) removable Appx packages." "OK"
    } catch {
        Write-Log "Failed to scan Appx packages: $($_.Exception.Message)" "ERROR"
    }
    Set-BusyState $false "Appx scan complete."
}

# ==============================================================================
# 10. MODULE 3 & 4: MAINTENANCE, NETWORK, POWER & UPDATES
# ==============================================================================
function Clear-FolderContents {
    param([string]$Path)
    $freed = 0L
    if (-not (Test-Path $Path)) { return 0L }
    Get-ChildItem -Path $Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            if ($_.PSIsContainer) {
                $sz = (Get-ChildItem -Path $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
                Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction Stop
                if ($sz) { $freed += $sz }
            } else {
                $len = $_.Length
                Remove-Item -Path $_.FullName -Force -ErrorAction Stop
                $freed += $len
            }
        } catch {}
    }
    return $freed
}

function Set-ActiveDns {
    param([string[]]$Servers, [string]$Label)
    Set-BusyState $true "Setting DNS to $Label..."
    try {
        $adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
        if (-not $adapters) {
            Write-Log "No active (Up) network adapters found." "WARN"
        } else {
            foreach ($ad in $adapters) {
                if ($Servers.Count -eq 0) {
                    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
                } else {
                    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses $Servers -ErrorAction SilentlyContinue
                }
                Write-Log "DNS set to $Label on '$($ad.Name)'." "OK"
            }
            & ipconfig.exe /flushdns 2>&1 | Out-Null
        }
    } catch {
        Write-Log "DNS change failed: $($_.Exception.Message)" "ERROR"
    }
    Set-BusyState $false "DNS updated ($Label)."
}

function Update-PowerStatusUI {
    try {
        $planOut = (& powercfg.exe /getactivescheme 2>&1 | Out-String).Trim()
        $planName = if ($planOut -match "\((.+)\)") { $Matches[1] } else { "Unknown" }
        $hiber = if ((Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\Power" "HibernateEnabled") -eq 1 -or (Test-Path "$env:SystemDrive\hiberfil.sys")) { "ENABLED" } else { "DISABLED" }
        $fast = if ((Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" "HiberbootEnabled") -eq 1) { "ENABLED" } else { "DISABLED" }
        $wuDrv = if ((Reg-Get "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" "ExcludeWUDriversInQualityUpdate") -eq 1) { "BLOCKED" } else { "ALLOWED" }
        $pauseExp = Reg-Get "HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings" "PauseUpdatesExpiryTime"
        $wuPause = if ($pauseExp) { "PAUSED until $($pauseExp.Substring(0,10))" } else { "ACTIVE" }
        $Controls['TxtPowerStatus'].Text = "Power Plan: $planName`r`nHibernation: $hiber  |  Fast Startup: $fast`r`nWU Driver Updates: $wuDrv  |  Windows Update: $wuPause"
    } catch {
        $Controls['TxtPowerStatus'].Text = "Unable to read power/update status."
    }
}

# ==============================================================================
# 11. MODULE 5, 6, 7, 8 & 9: NVME, DRIVERS, GPEDIT, VIRTUALIZATION, DASHBOARD
# ==============================================================================
function Test-NVMeRegVal {
    param([string]$Path, [string]$Name)
    $val = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    return ($null -ne $val -and $val.$Name -eq 1)
}

function Update-NVMeStatusUI {
    $Controls['LstNvmeFeatures'].Items.Clear()
    $Controls['LstNvmeSafeBoot'].Items.Clear()

    $enabledCount = 0
    foreach ($id in $NVMeFeatures.Keys) {
        $name = $NVMeFeatures[$id]
        $on = Test-NVMeRegVal -Path $NVMeRegPath -Name $id
        if ($on) { $enabledCount++ }
        $status = if ($on) { "ENABLED" } else { "DISABLED" }
        $item = New-Object System.Windows.Controls.ListBoxItem
        $item.Content = ("{0,-32} : {1}" -f $name, $status)
        $item.Foreground = if ($on) { $BrushConv.ConvertFromString('#198754') } else { $BrushConv.ConvertFromString('#DC3545') }
        $Controls['LstNvmeFeatures'].Items.Add($item) | Out-Null
    }

    $safeItems = @(
        @{ Label = "SafeMode Network (GUID)";     Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$NVMeSafeModeGuid" },
        @{ Label = "SafeMode Minimal (GUID)";     Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\$NVMeSafeModeGuid" },
        @{ Label = "SafeMode Network (nvmedisk)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\nvmedisk" },
        @{ Label = "SafeMode Minimal (nvmedisk)"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\nvmedisk" }
    )
    foreach ($s in $safeItems) {
        $present = Test-Path $s.Path
        $status = if ($present) { "PRESENT" } else { "NOT FOUND" }
        $item = New-Object System.Windows.Controls.ListBoxItem
        $item.Content = ("{0,-28} : {1}" -f $s.Label, $status)
        $item.Foreground = if ($present) { $BrushConv.ConvertFromString('#198754') } else { $BrushConv.ConvertFromString('#DC3545') }
        $Controls['LstNvmeSafeBoot'].Items.Add($item) | Out-Null
    }

    if ($enabledCount -eq $NVMeFeatures.Count) {
        $Controls['TxtNvmeOverall'].Text = "FULLY ENABLED"
        $Controls['TxtNvmeOverall'].Foreground = $BrushConv.ConvertFromString('#0F5132')
        $Controls['BdrNvmeOverall'].Background = $BrushConv.ConvertFromString('#D1E7DD')
    } elseif ($enabledCount -eq 0) {
        $Controls['TxtNvmeOverall'].Text = "DISABLED"
        $Controls['TxtNvmeOverall'].Foreground = $BrushConv.ConvertFromString('#842029')
        $Controls['BdrNvmeOverall'].Background = $BrushConv.ConvertFromString('#F8D7DA')
    } else {
        $Controls['TxtNvmeOverall'].Text = "PARTIALLY ENABLED ($enabledCount/$($NVMeFeatures.Count))"
        $Controls['TxtNvmeOverall'].Foreground = $BrushConv.ConvertFromString('#664D03')
        $Controls['BdrNvmeOverall'].Background = $BrushConv.ConvertFromString('#FFF3CD')
    }
}

function Set-NVMePatch {
    param([ValidateSet("Enable","Disable")][string]$Action)
    Set-BusyState $true "$Action Native NVMe..."
    Write-Log "=== $($Action)ing Native NVMe Registry ==="
    if ($Action -eq "Enable" -and -not (Test-Path $NVMeRegPath)) { New-Item -Path $NVMeRegPath -Force | Out-Null }

    foreach ($id in $NVMeFeatures.Keys) {
        $desc = $NVMeFeatures[$id]
        if ($Action -eq "Enable") {
            if (-not (Test-NVMeRegVal -Path $NVMeRegPath -Name $id)) {
                New-ItemProperty -Path $NVMeRegPath -Name $id -Value 1 -PropertyType DWord -Force | Out-Null
                Write-Log "Enabled $desc ($id)." "OK"
            }
        } else {
            if (Test-NVMeRegVal -Path $NVMeRegPath -Name $id) {
                Remove-ItemProperty -Path $NVMeRegPath -Name $id -Force | Out-Null
                Write-Log "Disabled $desc ($id)." "WARN"
            }
        }
    }

    $safeTargets = @(
        @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$NVMeSafeModeGuid"; Value = "Storage disks" },
        @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\$NVMeSafeModeGuid"; Value = "Storage disks" },
        @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\nvmedisk"; Value = "Service" },
        @{ Path = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal\nvmedisk"; Value = "Service" }
    )
    foreach ($t in $safeTargets) {
        if ($Action -eq "Enable") {
            if (-not (Test-Path $t.Path)) { New-Item -Path $t.Path -Force | Out-Null; Set-Item -Path $t.Path -Value $t.Value | Out-Null }
        } else {
            if (Test-Path $t.Path) { Remove-Item -Path $t.Path -Recurse -Force | Out-Null }
        }
    }
    Update-NVMeStatusUI
    Set-BusyState $false "Native NVMe $Action complete."
    $res = [System.Windows.MessageBox]::Show("Native NVMe $Action complete. Restart computer now?", "Restart Required", "YesNo", "Question")
    if ($res -eq "Yes") { Restart-Computer -Force }
}

function Select-FolderDialog {
    param([string]$Description, [bool]$ShowNewFolder = $true)
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = $Description
    $dlg.ShowNewFolderButton = $ShowNewFolder
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.SelectedPath }
    return $null
}

function Update-GpeditStatusUI {
    $ed = Get-WindowsEditionId
    $hasGpedit = Test-Path "$env:SystemRoot\System32\gpedit.msc"
    $stateStr = if ($hasGpedit) { "INSTALLED" } else { "NOT INSTALLED" }
    $homeStr = if (Is-HomeEdition $ed) { "Home Variant" } else { "Pro / Non-Home Edition" }
    $Controls['TxtGpeditStatus'].Text = "Detected Edition: $ed ($homeStr)  |  gpedit.msc: $stateStr"
}

function Update-VirtStatusUI {
    try {
        $vbs = Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity"
        $req = Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "RequirePlatformSecurityFeatures"
        $lsa = Reg-Get "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LsaCfgFlags"
        $bcdOut = & bcdedit.exe /enum "{current}" 2>&1 | Out-String
        $hvType = if ($bcdOut -match "hypervisorlaunchtype\s+(\S+)") { $Matches[1] } else { "Default/Not Set" }
        $hvFeat = "Not Installed"
        try {
            $f = Get-WindowsOptionalFeature -Online -FeatureName "Microsoft-Hyper-V" -ErrorAction SilentlyContinue
            if ($f) { $hvFeat = $f.State }
        } catch {}
        $vbsStr = if ($null -eq $vbs) { "Default" } elseif ($vbs -eq 1) { "ENABLED (1)" } else { "DISABLED (0)" }
        $reqStr = if ($null -eq $req) { "Default" } else { "$req" }
        $lsaStr = if ($null -eq $lsa) { "Default" } elseif ($lsa -eq 1) { "ENABLED (1)" } else { "DISABLED (0)" }
        $Controls['TxtVirtStatus'].Text = "VBS: $vbsStr  |  PlatformSec: $reqStr  |  LsaCfgFlags: $lsaStr`r`nHypervisorLaunchType: $hvType  |  Microsoft-Hyper-V: $hvFeat"
    } catch {
        $Controls['TxtVirtStatus'].Text = "Unable to read virtualization status."
    }
}

function Set-SecureVirtualization {
    param([ValidateSet("Enable","Disable")][string]$Action)
    $val = if ($Action -eq "Enable") { "1" } else { "0" }
    $bcdVal = if ($Action -eq "Enable") { "auto" } else { "off" }
    Set-BusyState $true "$Action Secure Virtualization..."
    Write-Log "=== $($Action)ing Secure Virtualization (VBS / LSA / Hypervisor: $bcdVal) ==="
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity" "REG_DWORD" $val
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" "RequirePlatformSecurityFeatures" "REG_DWORD" $val
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "LsaCfgFlags" "REG_DWORD" $val
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" "LsaCfgFlags" "REG_DWORD" $val
    & bcdedit.exe /set hypervisorlaunchtype $bcdVal 2>&1 | Out-Null
    Write-Log "Secure Virtualization set to $Action (hypervisorlaunchtype=$bcdVal)." "OK"
    Update-VirtStatusUI
    Set-BusyState $false "Secure Virtualization $Action complete."
    $res = [System.Windows.MessageBox]::Show("Secure Virtualization $($Action.ToLower())d. Restart computer now?", "Restart Required", "YesNo", "Question")
    if ($res -eq "Yes") { Restart-Computer -Force }
}

function Update-DashboardUI {
    try {
        $cpu = (Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1).Name
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
        $ramGB = if ($os) { [Math]::Round($os.TotalVisibleMemorySize / 1MB, 1) } else { "?" }
        $freeGB = if ($os) { [Math]::Round($os.FreePhysicalMemory / 1MB, 1) } else { "?" }
        $gpus = (Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ", "
        $Controls['TxtHwSummary'].Text = "OS     : $($os.Caption) (Build $($os.BuildNumber))`r`nCPU    : $cpu`r`nRAM    : $ramGB GB Total ($freeGB GB Free)`r`nGPU(s) : $gpus"

        $disks = Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
            $gb = [Math]::Round($_.Size / 1GB, 0)
            "$($_.FriendlyName)  |  $($_.MediaType)  |  ${gb} GB  |  Health: $($_.HealthStatus)"
        }
        $Controls['TxtDiskSummary'].Text = if ($disks) { $disks -join "`r`n" } else { "No physical disk data available." }
    } catch {
        $Controls['TxtHwSummary'].Text = "Unable to query hardware details."
    }
}

# ==============================================================================
# 12. EVENT HANDLERS
# ==============================================================================
$Window.Add_SourceInitialized({
    Set-WindowBackdrop -BackdropType $Script:BackdropCode -Dark $Script:IsDarkMode
})

$Controls['BtnThemeLight'].Add_Click({ Apply-Theme $false; Write-Log "Switched to Light Mode." })
$Controls['BtnThemeDark'].Add_Click({ Apply-Theme $true; Write-Log "Switched to Dark Mode." })
$Controls['CmbBackdrop'].Add_SelectionChanged({
    $sel = $Controls['CmbBackdrop'].SelectedItem
    if ($sel -and $sel.Tag) {
        Set-WindowBackdrop -BackdropType ([int]$sel.Tag) -Dark $Script:IsDarkMode
        Write-Log "Window material switched to $($sel.Content)."
    }
})

# AIO Controls & Presets
$Controls['BtnRefreshAIO'].Add_Click({ Update-AIOStatusBadges; Write-Log "AIO tweak status rescanned." })
$Controls['BtnSelectAll'].Add_Click({
    foreach ($c in @('ChkBloatStart','ChkAiEdge','ChkWidgets','ChkPrivacy','ChkPerfGaming','ChkClassicUI')) { $Controls[$c].IsChecked = $true }
})
$Controls['BtnSelectNone'].Add_Click({
    foreach ($c in @('ChkBloatStart','ChkAiEdge','ChkWidgets','ChkPrivacy','ChkPerfGaming','ChkClassicUI')) { $Controls[$c].IsChecked = $false }
})
$Controls['BtnPresetGaming'].Add_Click({
    $Controls['ChkBloatStart'].IsChecked = $false
    $Controls['ChkAiEdge'].IsChecked     = $true
    $Controls['ChkWidgets'].IsChecked    = $true
    $Controls['ChkPrivacy'].IsChecked    = $false
    $Controls['ChkPerfGaming'].IsChecked = $true
    $Controls['ChkClassicUI'].IsChecked  = $true
    Write-Log "Preset loaded: Gaming Minimal (AI/Edge + Widgets + Perf/Gaming + Classic UI)."
})
$Controls['BtnPresetPrivacy'].Add_Click({
    $Controls['ChkBloatStart'].IsChecked = $true
    $Controls['ChkAiEdge'].IsChecked     = $true
    $Controls['ChkWidgets'].IsChecked    = $true
    $Controls['ChkPrivacy'].IsChecked    = $true
    $Controls['ChkPerfGaming'].IsChecked = $false
    $Controls['ChkClassicUI'].IsChecked  = $false
    Write-Log "Preset loaded: Privacy Focused (Bloat + AI/Edge + Widgets + Privacy/Telemetry)."
})
$Controls['BtnExportProfile'].Add_Click({
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = "JSON Profile (*.json)|*.json"
    $sfd.FileName = "Win11_Optimizer_Profile.json"
    $sfd.InitialDirectory = $ScriptDir
    if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $prof = [ordered]@{
            BloatStart   = [bool]$Controls['ChkBloatStart'].IsChecked
            AiEdge       = [bool]$Controls['ChkAiEdge'].IsChecked
            Widgets      = [bool]$Controls['ChkWidgets'].IsChecked
            Privacy      = [bool]$Controls['ChkPrivacy'].IsChecked
            PerfGaming   = [bool]$Controls['ChkPerfGaming'].IsChecked
            ClassicUI    = [bool]$Controls['ChkClassicUI'].IsChecked
            RestorePoint = [bool]$Controls['ChkRestorePoint'].IsChecked
            DarkMode     = [bool]$Script:IsDarkMode
            BackdropCode = [int]$Script:BackdropCode
        }
        $prof | ConvertTo-Json | Out-File -FilePath $sfd.FileName -Encoding UTF8
        Write-Log "Profile exported to $($sfd.FileName)" "OK"
    }
})
$Controls['BtnImportProfile'].Add_Click({
    $ofd = New-Object System.Windows.Forms.OpenFileDialog
    $ofd.Filter = "JSON Profile (*.json)|*.json"
    $ofd.InitialDirectory = $ScriptDir
    if ($ofd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        try {
            $prof = Get-Content -Path $ofd.FileName -Raw | ConvertFrom-Json
            $Controls['ChkBloatStart'].IsChecked   = [bool]$prof.BloatStart
            $Controls['ChkAiEdge'].IsChecked       = [bool]$prof.AiEdge
            $Controls['ChkWidgets'].IsChecked      = [bool]$prof.Widgets
            $Controls['ChkPrivacy'].IsChecked      = [bool]$prof.Privacy
            $Controls['ChkPerfGaming'].IsChecked   = [bool]$prof.PerfGaming
            $Controls['ChkClassicUI'].IsChecked    = [bool]$prof.ClassicUI
            $Controls['ChkRestorePoint'].IsChecked = [bool]$prof.RestorePoint
            if ($null -ne $prof.DarkMode) { Apply-Theme ([bool]$prof.DarkMode) }
            Write-Log "Profile imported from $($ofd.FileName)" "OK"
        } catch {
            Write-Log "Invalid profile JSON: $($_.Exception.Message)" "ERROR"
        }
    }
})

$Controls['BtnApplyAIO'].Add_Click({
    $any = $Controls['ChkBloatStart'].IsChecked -or $Controls['ChkAiEdge'].IsChecked -or
           $Controls['ChkWidgets'].IsChecked -or $Controls['ChkPrivacy'].IsChecked -or
           $Controls['ChkPerfGaming'].IsChecked -or $Controls['ChkClassicUI'].IsChecked
    if (-not $any) { [System.Windows.MessageBox]::Show("Select at least one category.", "Nothing Selected", "OK", "Information") | Out-Null; return }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Set-BusyState $true "Applying selected Windows 11 tweaks..."
    Write-Log "=== Starting AIO Optimization ==="
    if ($Controls['ChkRestorePoint'].IsChecked) {
        Write-Log "Creating System Restore Point..."
        try {
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
            Checkpoint-Computer -Description "Before Win11 AIO Optimizer (vermaG)" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
            Write-Log "System Restore Point created." "OK"
        } catch { Write-Log "Restore Point skipped: $($_.Exception.Message)" "WARN" }
    }
    if ($Controls['ChkBloatStart'].IsChecked) { Apply-BloatStart }
    if ($Controls['ChkAiEdge'].IsChecked)     { Apply-AiEdge }
    if ($Controls['ChkWidgets'].IsChecked)    { Apply-Widgets }
    if ($Controls['ChkPrivacy'].IsChecked)    { Apply-Privacy }
    if ($Controls['ChkPerfGaming'].IsChecked) { Apply-PerfGaming }
    if ($Controls['ChkClassicUI'].IsChecked)  { Apply-ClassicUI }

    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA" "REG_DWORD" "1"
    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    Update-AIOStatusBadges
    Write-Log "=== AIO Optimization Complete in ${elapsed}s! ===" "OK"
    Set-BusyState $false "AIO Optimization Complete (${elapsed}s)."
    [System.Windows.MessageBox]::Show("Selected optimizations completed in ${elapsed} seconds!`nRestart your computer for all changes to take full effect.", "Optimization Complete", "OK", "Information") | Out-Null
})

$Controls['BtnRevertAIO'].Add_Click({
    $any = $Controls['ChkBloatStart'].IsChecked -or $Controls['ChkAiEdge'].IsChecked -or
           $Controls['ChkWidgets'].IsChecked -or $Controls['ChkPrivacy'].IsChecked -or
           $Controls['ChkPerfGaming'].IsChecked -or $Controls['ChkClassicUI'].IsChecked
    if (-not $any) { [System.Windows.MessageBox]::Show("Select at least one category to revert.", "Nothing Selected", "OK", "Information") | Out-Null; return }
    if ([System.Windows.MessageBox]::Show("Revert all selected categories back to Windows 11 defaults?", "Confirm Reversal", "YesNo", "Warning") -ne "Yes") { return }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Set-BusyState $true "Reverting selected tweaks to Windows 11 defaults..."
    Write-Log "=== Starting Default Reversal ==="
    if ($Controls['ChkBloatStart'].IsChecked) { Revert-BloatStart }
    if ($Controls['ChkAiEdge'].IsChecked)     { Revert-AiEdge }
    if ($Controls['ChkWidgets'].IsChecked)    { Revert-Widgets }
    if ($Controls['ChkPrivacy'].IsChecked)    { Revert-Privacy }
    if ($Controls['ChkPerfGaming'].IsChecked) { Revert-PerfGaming }
    if ($Controls['ChkClassicUI'].IsChecked)  { Revert-ClassicUI }

    Reg-Add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "EnableLUA" "REG_DWORD" "1"
    $sw.Stop()
    $elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 2)
    Update-AIOStatusBadges
    Write-Log "=== Default Reversal Complete in ${elapsed}s! ===" "OK"
    Set-BusyState $false "Default Reversal Complete (${elapsed}s)."
    [System.Windows.MessageBox]::Show("Selected categories reverted to Windows 11 defaults in ${elapsed} seconds.`nPlease restart your computer.", "Reversal Complete", "OK", "Information") | Out-Null
})

# Appx Bloatware Events
$Controls['BtnAppxScan'].Add_Click({ Scan-AppxPackages })
$Controls['TxtAppxSearch'].Add_TextChanged({ Render-AppxList $Controls['TxtAppxSearch'].Text })
$Controls['BtnAppxClearSel'].Add_Click({ foreach ($e in $Script:AllAppxItems) { $e.CheckBox.IsChecked = $false } })
$Controls['BtnAppxSelectBloat'].Add_Click({
    if ($Script:AllAppxItems.Count -eq 0) { Scan-AppxPackages }
    $count = 0
    foreach ($e in $Script:AllAppxItems) {
        $match = $false
        foreach ($pat in $CommonBloatPatterns) { if ($e.Name -like "*$pat*") { $match = $true; break } }
        $e.CheckBox.IsChecked = $match
        if ($match) { $count++ }
    }
    Write-Log "Selected $count common bloatware packages."
})
$Controls['BtnAppxRemove'].Add_Click({
    $targets = @($Script:AllAppxItems | Where-Object { $_.CheckBox.IsChecked })
    if ($targets.Count -eq 0) { [System.Windows.MessageBox]::Show("Check at least one app to remove.", "None Selected", "OK", "Information") | Out-Null; return }
    if ([System.Windows.MessageBox]::Show("Remove $($targets.Count) selected Appx package(s)?", "Confirm Removal", "YesNo", "Warning") -ne "Yes") { return }

    Set-BusyState $true "Removing $($targets.Count) Appx packages..."
    foreach ($t in $targets) {
        Write-Log "Removing $($t.Name)..."
        try {
            Remove-AppxPackage -Package $t.FullName -ErrorAction Stop
            Write-Log "Removed $($t.Name)." "OK"
        } catch {
            Write-Log "Could not remove $($t.Name): $($_.Exception.Message)" "WARN"
        }
    }
    Scan-AppxPackages
    Set-BusyState $false "Appx removal complete."
})

# Maintenance & Network Events
$Controls['BtnRunCleaner'].Add_Click({
    Set-BusyState $true "Cleaning selected caches..."
    Write-Log "=== Starting Junk & Cache Cleaner ==="
    $totalBytes = 0L
    if ($Controls['ChkCleanUserTemp'].IsChecked) { $totalBytes += Clear-FolderContents $env:TEMP }
    if ($Controls['ChkCleanWinTemp'].IsChecked)  { $totalBytes += Clear-FolderContents "$env:SystemRoot\Temp" }
    if ($Controls['ChkCleanWUCache'].IsChecked) {
        Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
        $totalBytes += Clear-FolderContents "$env:SystemRoot\SoftwareDistribution\Download"
        Start-Service -Name wuauserv -ErrorAction SilentlyContinue
    }
    if ($Controls['ChkCleanDXCache'].IsChecked) {
        $totalBytes += Clear-FolderContents "$env:LOCALAPPDATA\D3DSCache"
    }
    if ($Controls['ChkCleanRecycle'].IsChecked) {
        try { Clear-RecycleBin -Force -ErrorAction SilentlyContinue } catch {}
        Write-Log "Recycle Bin emptied."
    }
    $mb = [Math]::Round($totalBytes / 1MB, 2)
    Write-Log "Cleanup complete! Freed approximately $mb MB." "OK"
    Set-BusyState $false "Cleanup complete ($mb MB freed)."
})

$Controls['BtnRunSFC'].Add_Click({
    Set-BusyState $true "Running SFC /scannow..."
    Write-Log "=== Running sfc /scannow ==="
    Invoke-AsyncCommand -FilePath "sfc.exe" -Arguments "/scannow" | Out-Null
    Write-Log "SFC scan finished." "OK"
    Set-BusyState $false "SFC scan complete."
})
$Controls['BtnRunDISMHealth'].Add_Click({
    Set-BusyState $true "Running DISM RestoreHealth..."
    Write-Log "=== Running DISM /Online /Cleanup-Image /RestoreHealth ==="
    Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/Online /Cleanup-Image /RestoreHealth" | Out-Null
    Write-Log "DISM RestoreHealth finished." "OK"
    Set-BusyState $false "DISM RestoreHealth complete."
})
$Controls['BtnRunDISMCleanup'].Add_Click({
    Set-BusyState $true "Running DISM StartComponentCleanup..."
    Write-Log "=== Running DISM /Online /Cleanup-Image /StartComponentCleanup ==="
    Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/Online /Cleanup-Image /StartComponentCleanup" | Out-Null
    Write-Log "DISM StartComponentCleanup finished." "OK"
    Set-BusyState $false "DISM ComponentCleanup complete."
})

$Controls['BtnDnsCloudflare'].Add_Click({ Set-ActiveDns @("1.1.1.1","1.0.0.1") "Cloudflare (1.1.1.1)" })
$Controls['BtnDnsGoogle'].Add_Click({ Set-ActiveDns @("8.8.8.8","8.8.4.4") "Google (8.8.8.8)" })
$Controls['BtnDnsQuad9'].Add_Click({ Set-ActiveDns @("9.9.9.9","149.112.112.112") "Quad9 (9.9.9.9)" })
$Controls['BtnDnsAuto'].Add_Click({ Set-ActiveDns @() "Automatic (DHCP)" })
$Controls['BtnFlushDns'].Add_Click({
    & ipconfig.exe /flushdns 2>&1 | Out-Null
    Write-Log "DNS resolver cache flushed." "OK"
})
$Controls['BtnResetNet'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Reset Winsock and TCP/IP stack? A restart is recommended afterwards.", "Confirm Network Reset", "YesNo", "Warning") -ne "Yes") { return }
    Set-BusyState $true "Resetting Winsock & TCP/IP..."
    & netsh.exe winsock reset 2>&1 | Out-Null
    & netsh.exe int ip reset 2>&1 | Out-Null
    & ipconfig.exe /flushdns 2>&1 | Out-Null
    Write-Log "Winsock & TCP/IP reset complete. Restart PC to finish." "OK"
    Set-BusyState $false "Network reset complete."
})

# Power & Windows Update Events
$Controls['BtnPowerRefresh'].Add_Click({ Update-PowerStatusUI; Write-Log "Power & Update status refreshed." })
$Controls['BtnUltimatePerf'].Add_Click({
    Set-BusyState $true "Activating Ultimate Performance power plan..."
    $dup = & powercfg.exe -duplicatescheme e9a42b02-d5df-448d-aa00-03f14749eb61 2>&1 | Out-String
    if ($dup -match "([0-9a-fA-F-]{36})") {
        $guid = $Matches[1]
        & powercfg.exe /setactive $guid 2>&1 | Out-Null
        Write-Log "Ultimate Performance power plan activated ($guid)." "OK"
    } else {
        $list = & powercfg.exe /list 2>&1 | Out-String
        if ($list -match "([0-9a-fA-F-]{36})\s+\(Ultimate Performance\)") {
            & powercfg.exe /setactive $Matches[1] 2>&1 | Out-Null
            Write-Log "Ultimate Performance power plan activated." "OK"
        } else {
            Write-Log "Could not unlock Ultimate Performance plan on this hardware (Modern Standby)." "WARN"
        }
    }
    Update-PowerStatusUI
    Set-BusyState $false "Power plan updated."
})
$Controls['BtnHiberOff'].Add_Click({ & powercfg.exe /h off 2>&1 | Out-Null; Write-Log "Hibernation disabled (hiberfil.sys removed)." "OK"; Update-PowerStatusUI })
$Controls['BtnHiberOn'].Add_Click({ & powercfg.exe /h on 2>&1 | Out-Null; Write-Log "Hibernation enabled." "OK"; Update-PowerStatusUI })
$Controls['BtnFastBootOff'].Add_Click({
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" "HiberbootEnabled" "REG_DWORD" "0"
    Write-Log "Fast Startup disabled (safe for dual-boot)." "OK"; Update-PowerStatusUI
})
$Controls['BtnFastBootOn'].Add_Click({
    Reg-Add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" "HiberbootEnabled" "REG_DWORD" "1"
    Write-Log "Fast Startup enabled." "OK"; Update-PowerStatusUI
})
$Controls['BtnBlockWUDrivers'].Add_Click({
    Reg-Add "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" "ExcludeWUDriversInQualityUpdate" "REG_DWORD" "1"
    Write-Log "Windows Update automatic driver updates blocked." "OK"; Update-PowerStatusUI
})
$Controls['BtnAllowWUDrivers'].Add_Click({
    Reg-Del "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate" "ExcludeWUDriversInQualityUpdate"
    Write-Log "Windows Update driver updates allowed." "OK"; Update-PowerStatusUI
})
$Controls['BtnPauseWU'].Add_Click({
    $start = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $end   = (Get-Date).ToUniversalTime().AddDays(35).ToString("yyyy-MM-ddTHH:mm:ssZ")
    $ux = "HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    Reg-Add $ux "FlightSettingsMaxPauseDays" "REG_DWORD" "35"
    Reg-Add $ux "PauseUpdatesStartTime" "REG_SZ" $start
    Reg-Add $ux "PauseUpdatesExpiryTime" "REG_SZ" $end
    Reg-Add $ux "PauseFeatureUpdatesStartTime" "REG_SZ" $start
    Reg-Add $ux "PauseFeatureUpdatesEndTime" "REG_SZ" $end
    Reg-Add $ux "PauseQualityUpdatesStartTime" "REG_SZ" $start
    Reg-Add $ux "PauseQualityUpdatesEndTime" "REG_SZ" $end
    Write-Log "Windows Updates paused for 35 days (until $($end.Substring(0,10)))." "OK"; Update-PowerStatusUI
})
$Controls['BtnResumeWU'].Add_Click({
    $ux = "HKLM\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    foreach ($k in @("PauseUpdatesStartTime","PauseUpdatesExpiryTime","PauseFeatureUpdatesStartTime","PauseFeatureUpdatesEndTime","PauseQualityUpdatesStartTime","PauseQualityUpdatesEndTime")) {
        Reg-Del $ux $k
    }
    Write-Log "Windows Updates resumed." "OK"; Update-PowerStatusUI
})

# NVMe Events
$Controls['BtnNvmeRefresh'].Add_Click({ Update-NVMeStatusUI; Write-Log "NVMe status refreshed." })
$Controls['BtnNvmeEnable'].Add_Click({ Set-NVMePatch -Action "Enable" })
$Controls['BtnNvmeDisable'].Add_Click({ Set-NVMePatch -Action "Disable" })

# Driver Backup & Restore Events (Async!)
$Controls['BtnBackupDrivers'].Add_Click({
    $folder = Select-FolderDialog -Description "Select a folder to back up all 3rd-party device drivers:" -ShowNewFolder $true
    if (-not $folder) { return }
    Set-BusyState $true "Exporting 3rd-party drivers to $folder..."
    Write-Log "Exporting drivers via DISM to: $folder"
    $Controls['TxtLastBackupPath'].Text = "Last backup: $folder"
    Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/online /export-driver /destination:`"$folder`"" | Out-Null
    Write-Log "Driver backup finished -> $folder" "OK"
    Set-BusyState $false "Driver backup complete."
    [System.Windows.MessageBox]::Show("Device drivers exported to:`n$folder", "Driver Backup Complete", "OK", "Information") | Out-Null
})
$Controls['BtnRestoreDrivers'].Add_Click({
    $folder = Select-FolderDialog -Description "Select the folder containing your previously exported device drivers:" -ShowNewFolder $false
    if (-not $folder) { return }
    if ([System.Windows.MessageBox]::Show("Install drivers from:`n$folder`nWindows may restart if needed. Save open work first. Continue?", "Confirm Driver Restore", "YesNo", "Warning") -ne "Yes") { return }
    Set-BusyState $true "Restoring drivers from $folder..."
    Write-Log "Restoring drivers via PnPUtil from: $folder"
    Invoke-AsyncCommand -FilePath "pnputil.exe" -Arguments "/add-driver `"$folder\*.inf`" /subdirs /install /reboot" -LogAllLines | Out-Null
    Write-Log "Driver restore operation finished." "OK"
    Set-BusyState $false "Driver restore complete."
})
$Controls['BtnOpenDevMgmt'].Add_Click({ Write-Log "Launching Device Manager..."; Start-Process "devmgmt.msc" })

# Group Policy Events (Async!)
$Controls['BtnGpeditEnable'].Add_Click({
    $ed = Get-WindowsEditionId
    if ($Controls['ChkGpeditHomeOnly'].IsChecked -and -not (Is-HomeEdition $ed)) {
        Write-Log "Edition '$ed' is non-Home. Skipped GPEDIT install (uncheck Smart Edition Check to force)." "WARN"
        return
    }
    Set-BusyState $true "Installing Group Policy packages via DISM..."
    $pkgDir = "$env:SystemRoot\servicing\Packages"
    $packages = @()
    $packages += Get-ChildItem -Path $pkgDir -Filter "Microsoft-Windows-GroupPolicy-ClientExtensions-Package~3*.mum" -ErrorAction SilentlyContinue
    $packages += Get-ChildItem -Path $pkgDir -Filter "Microsoft-Windows-GroupPolicy-ClientTools-Package~3*.mum" -ErrorAction SilentlyContinue
    if ($packages.Count -eq 0) {
        Write-Log "No Group Policy .mum packages found in $pkgDir." "ERROR"
    } else {
        foreach ($pkg in $packages) {
            Write-Log "Installing $($pkg.Name)..."
            Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/online /norestart /add-package:`"$($pkg.FullName)`"" | Out-Null
        }
        Write-Log "Group Policy packages installation complete." "OK"
    }
    Update-GpeditStatusUI
    Set-BusyState $false "Group Policy install finished."
})
$Controls['BtnGpeditRemove'].Add_Click({
    $ed = Get-WindowsEditionId
    if ($Controls['ChkGpeditHomeOnly'].IsChecked -and -not (Is-HomeEdition $ed)) { Write-Log "Non-Home edition; skipped GPEDIT removal." "WARN"; return }
    if ([System.Windows.MessageBox]::Show("Remove installed Group Policy ClientExtensions & ClientTools packages?", "Confirm Removal", "YesNo", "Warning") -ne "Yes") { return }
    Set-BusyState $true "Removing Group Policy packages..."
    try {
        $pkgs = Get-WindowsPackage -Online | Where-Object {
            $_.PackageName -like '*Microsoft-Windows-GroupPolicy-ClientExtensions-Package*' -or
            $_.PackageName -like '*Microsoft-Windows-GroupPolicy-ClientTools-Package*'
        }
        foreach ($p in $pkgs) {
            Write-Log "Removing $($p.PackageName)..."
            Remove-WindowsPackage -Online -PackageName $p.PackageName -NoRestart -ErrorAction SilentlyContinue | Out-Null
        }
        Write-Log "Group Policy packages removed." "OK"
    } catch { Write-Log "Failed to remove GP packages: $($_.Exception.Message)" "ERROR" }
    Update-GpeditStatusUI
    Set-BusyState $false "Group Policy removal finished."
})
$Controls['BtnGpeditLaunch'].Add_Click({
    if (Test-Path "$env:SystemRoot\System32\gpedit.msc") { Start-Process "gpedit.msc" }
    else { [System.Windows.MessageBox]::Show("gpedit.msc not found. Enable Group Policy first.", "Not Found", "OK", "Warning") | Out-Null }
})

# Virtualization & Hyper-V Events (Async!)
$Controls['BtnVirtRefresh'].Add_Click({ Update-VirtStatusUI; Write-Log "Virtualization & Hyper-V status refreshed." })
$Controls['BtnDisableSecVirt'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Disable VBS, Credential Guard (LsaCfgFlags=0), and set hypervisorlaunchtype to OFF?", "Confirm", "YesNo", "Warning") -eq "Yes") {
        Set-SecureVirtualization -Action "Disable"
    }
})
$Controls['BtnEnableSecVirt'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Enable VBS, Credential Guard (LsaCfgFlags=1), and set hypervisorlaunchtype to AUTO?", "Confirm", "YesNo", "Question") -eq "Yes") {
        Set-SecureVirtualization -Action "Enable"
    }
})
$Controls['BtnEnableHyperV'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Install *Hyper-V*.mum packages and enable Microsoft-Hyper-V via DISM?", "Install Hyper-V", "YesNo", "Question") -ne "Yes") { return }
    Set-BusyState $true "Installing Hyper-V packages & enabling feature..."
    $packages = Get-ChildItem -Path "$env:SystemRoot\servicing\Packages" -Filter "*Hyper-V*.mum" -ErrorAction SilentlyContinue
    if ($packages) {
        foreach ($pkg in $packages) {
            Write-Log "Adding package: $($pkg.Name)"
            Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/online /norestart /add-package:`"$($pkg.FullName)`"" | Out-Null
        }
    }
    Write-Log "Enabling Microsoft-Hyper-V feature..."
    Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/online /enable-feature /featurename:Microsoft-Hyper-V /All /LimitAccess /NoRestart" | Out-Null
    Update-VirtStatusUI
    Set-BusyState $false "Hyper-V installation finished."
    if ([System.Windows.MessageBox]::Show("Hyper-V installation finished. Restart computer now?", "Restart Required", "YesNo", "Question") -eq "Yes") { Restart-Computer -Force }
})
$Controls['BtnDisableHyperV'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Disable Microsoft-Hyper-V feature via DISM?", "Disable Hyper-V", "YesNo", "Warning") -ne "Yes") { return }
    Set-BusyState $true "Disabling Hyper-V feature..."
    Invoke-AsyncCommand -FilePath "dism.exe" -Arguments "/online /disable-feature /featurename:Microsoft-Hyper-V-All /NoRestart" | Out-Null
    Update-VirtStatusUI
    Set-BusyState $false "Hyper-V disabled."
    if ([System.Windows.MessageBox]::Show("Hyper-V disabled. Restart computer now?", "Restart Required", "YesNo", "Question") -eq "Yes") { Restart-Computer -Force }
})

# Dashboard & Quick Tools Events
$Controls['BtnDashRefresh'].Add_Click({ Update-DashboardUI; Write-Log "Hardware & disk health refreshed." })
$Controls['BtnLaunchServices'].Add_Click({ Start-Process "services.msc" })
$Controls['BtnLaunchDiskMgmt'].Add_Click({ Start-Process "diskmgmt.msc" })
$Controls['BtnLaunchMsconfig'].Add_Click({ Start-Process "msconfig.exe" })
$Controls['BtnLaunchRegedit'].Add_Click({ Start-Process "regedit.exe" })
$Controls['BtnLaunchTaskMgr'].Add_Click({ Start-Process "taskmgr.exe" })
$Controls['BtnLaunchAppwiz'].Add_Click({ Start-Process "appwiz.cpl" })

# Log & Footer Events
$Controls['BtnClearLog'].Add_Click({ $Controls['TxtLog'].Clear() })
$Controls['BtnSaveLog'].Add_Click({
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = "Text Files (*.txt)|*.txt|All Files (*.*)|*.*"
    $sfd.FileName = "Win11_Optimizer_Log_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"
    $sfd.InitialDirectory = $ScriptDir
    if ($sfd.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $Controls['TxtLog'].Text | Out-File -FilePath $sfd.FileName -Encoding UTF8
        Write-Log "Log saved to $($sfd.FileName)" "OK"
    }
})
$Controls['BtnRestartExplorer'].Add_Click({
    Write-Log "Restarting Windows Explorer..."
    Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 700
    if (-not (Get-Process -Name explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
    Write-Log "Windows Explorer restarted." "OK"
})
$Controls['BtnRebootPC'].Add_Click({
    if ([System.Windows.MessageBox]::Show("Restart your computer now?", "Confirm Restart", "YesNo", "Warning") -eq "Yes") { Restart-Computer -Force }
})

# ==============================================================================
# 13. INITIALIZE & SHOW WINDOW
# ==============================================================================
Select-NavPage 'PageAIO'
$edition = Get-WindowsEditionId
$build = Get-WindowsBuildNumber
$psVer = "$($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
$Controls['TxtSysInfo'].Text = "Windows $edition`r`nBuild $build  |  PS $psVer"

if ($build -gt 0 -and $build -lt 26100) {
    $Controls['TxtNvmeWarning'].Text = "WARNING: Build $build is below 26100 (Germanium). Native NVMe requires Build 26100+. Intel 660p is not supported."
    $Controls['TxtNvmeWarning'].Foreground = [System.Windows.Media.Brushes]::Firebrick
}

Update-AIOStatusBadges
Update-PowerStatusUI
Update-NVMeStatusUI
Update-GpeditStatusUI
Update-VirtStatusUI
Write-Log "Win11 Optimizer Suite v2.0 ready (Build $build, Edition: $edition)." "OK"

$null = $Window.ShowDialog()
