"""
Sample APK Generator for Testing and Dashboard Demonstrations.
Creates well-formed Android APK archives with binary manifests and DEX payloads.
"""

import os
import zipfile
from pathlib import Path
from app.core.config import settings

def create_sample_apk(
    output_filename: str,
    package_name: str,
    app_label: str,
    permissions: list,
    activities: list,
    services: list,
    receivers: list,
    api_signatures: list
) -> str:
    """Creates a sample APK ZIP archive with manifest and DEX bytecode strings."""
    samples_dir = settings.DATASETS_DIR / "raw" / "samples"
    samples_dir.mkdir(parents=True, exist_ok=True)
    out_path = samples_dir / output_filename

    # Build manifest string payload
    manifest_lines = [
        f"package {package_name}",
        f"versionCode 100",
        f"versionName 1.0.0",
        f"label {app_label}"
    ]
    for p in permissions:
        manifest_lines.append(f"uses-permission {p}")
    for a in activities:
        manifest_lines.append(f"activity {package_name}.{a}")
    for s in services:
        manifest_lines.append(f"service {package_name}.{s}")
    for r in receivers:
        manifest_lines.append(f"receiver {package_name}.{r}")

    manifest_bytes = "\n".join(manifest_lines).encode('utf-8')

    # Build DEX payload with magic and signatures
    dex_header = b"dex\n035\x00" + b"\x00" * 32
    dex_body = "\n".join([f"INVOKE: {sig}" for sig in api_signatures]).encode('utf-8')
    dex_bytes = dex_header + dex_body

    with zipfile.ZipFile(out_path, 'w', compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("res/values/strings.xml", f"<resources><string name='app_name'>{app_label}</string></resources>")

    print(f"Created sample APK: {out_path} ({os.path.getsize(out_path)} bytes)")
    return str(out_path)

def generate_all_sample_apks():
    """Generates Benign, Crypto Ransomware, and Locker Ransomware sample APKs."""
    # 1. Benign Calculator App
    create_sample_apk(
        output_filename="ScientificCalculator_v2.4.apk",
        package_name="com.android.calculator.scientific",
        app_label="Scientific Calculator Pro",
        permissions=[
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE"
        ],
        activities=["MainActivity", "HistoryActivity", "SettingsActivity"],
        services=[],
        receivers=[],
        api_signatures=[
            "Ljava/net/HttpURLConnection;->connect",
            "Ljava/lang/Math;->sqrt"
        ]
    )

    # 2. Crypto Ransomware (WannaLocker variant)
    create_sample_apk(
        output_filename="Android_WannaLocker_Payload.apk",
        package_name="com.android.security.patch.updater",
        app_label="Critical System Security Patch",
        permissions=[
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.WAKE_LOCK"
        ],
        activities=["PatchMainActivity", "DecryptHelpActivity"],
        services=["BackgroundSyncService", "CryptoWorkerService"],
        receivers=["BootCompletedReceiver"],
        api_signatures=[
            "Ljavax/crypto/Cipher;->getInstance",
            "Ljavax/crypto/spec/SecretKeySpec;-><init>",
            "Ljavax/crypto/Cipher;->doFinal",
            "Ljava/io/File;->renameTo",
            "Ljava/io/File;->delete",
            "Ljava/io/FileOutputStream;->write",
            "Ljava/net/HttpURLConnection;->connect"
        ]
    )

    # 3. Locker Ransomware (Svpeng / Police Locker variant)
    create_sample_apk(
        output_filename="FederalPenalty_Locker.apk",
        package_name="com.fbi.cybercrime.penalty.warning",
        app_label="Cyber Police Warning & Fine",
        permissions=[
            "android.permission.INTERNET",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.BIND_DEVICE_ADMIN",
            "android.permission.DISABLE_KEYGUARD",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.WAKE_LOCK",
            "android.permission.KILL_BACKGROUND_PROCESSES"
        ],
        activities=["PoliceWarningOverlayActivity", "PaymentRedemptionActivity"],
        services=["LockscreenEnforcerService"],
        receivers=["DeviceAdminReceiver", "BootEnforcerReceiver"],
        api_signatures=[
            "Landroid/app/admin/DevicePolicyManager;->lockNow",
            "Landroid/app/admin/DevicePolicyManager;->resetPassword",
            "Landroid/view/WindowManager$LayoutParams;->TYPE_APPLICATION_OVERLAY",
            "Ljava/lang/Runtime;->exec"
        ]
    )

if __name__ == "__main__":
    generate_all_sample_apks()
