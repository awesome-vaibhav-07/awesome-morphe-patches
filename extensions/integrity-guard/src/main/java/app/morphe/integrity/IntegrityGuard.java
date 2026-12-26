package app.morphe.integrity;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Debug;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.util.Base64;
import android.util.Log;
import android.widget.Toast;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lightweight, open-source runtime integrity guard for Android apps.
 *
 * Performs defensive self-checks against casual repackaging, renaming,
 * unauthorized installers, and debuggable builds. For high-assurance
 * protection against determined reverse engineers, combine this with
 * R8/ProGuard obfuscation, Google Play Automatic Integrity Protection,
 * and server-verified Play Integrity API attestation.
 *
 * Static configuration fields are populated at patch time by
 * AppIntegrityGuardPatch.
 */
public final class IntegrityGuard {
    private static final String TAG = "AppIntegrityGuard";

    // Response modes: "warn" | "dialog" | "exit"
    public static String EXPECTED_PACKAGE_ENC = "";
    public static String EXPECTED_SHA256_ENC = "";
    public static String ALLOWED_INSTALLER_ENC = "";
    public static String RESPONSE_MODE = "warn";
    public static int XOR_KEY = 0x5A;
    // Bitmask: 1=signature, 2=package, 4=installer, 8=debuggable, 16=debugger
    public static int CHECK_MASK = 3;

    private static final int FLAG_SIGNATURE = 1;
    private static final int FLAG_PACKAGE = 2;
    private static final int FLAG_INSTALLER = 4;
    private static final int FLAG_DEBUGGABLE = 8;
    private static final int FLAG_DEBUGGER = 16;

    private static final AtomicBoolean REPORTED = new AtomicBoolean(false);

    private IntegrityGuard() {
    }

    /**
     * Single-argument entry point injected into Application.onCreate() and/or
     * Activity.onCreate() so callers never need extra Dalvik registers.
     */
    public static void verify(Context context) {
        if (context == null) {
            return;
        }
        try {
            String failure = evaluateChecks(context);
            if (failure != null) {
                handleViolation(context, failure);
            }
        } catch (Throwable t) {
            Log.w(TAG, "Integrity verification error: " + t.getMessage());
        }
    }

    private static String evaluateChecks(Context context) {
        // 1. Package name verification (detects unauthorized renaming / cloning).
        if ((CHECK_MASK & FLAG_PACKAGE) != 0) {
            String expectedPkg = decode(EXPECTED_PACKAGE_ENC);
            if (!expectedPkg.isEmpty()) {
                String actualPkg = context.getPackageName();
                if (!expectedPkg.equals(actualPkg)) {
                    return "Package identity mismatch.";
                }
            }
        }

        // 2. Signing certificate SHA-256 pinning (detects repackaging / re-signing).
        if ((CHECK_MASK & FLAG_SIGNATURE) != 0) {
            String expectedSha = decode(EXPECTED_SHA256_ENC).replace(":", "").toUpperCase();
            if (!expectedSha.isEmpty()) {
                if (!verifySigningCert(context, expectedSha)) {
                    return "App signature verification failed.";
                }
            }
        }

        // 3. Installer store verification (optional).
        if ((CHECK_MASK & FLAG_INSTALLER) != 0) {
            String allowed = decode(ALLOWED_INSTALLER_ENC);
            if (!allowed.isEmpty()) {
                String actualInstaller = getInstallerPackage(context);
                if (!allowed.equals(actualInstaller)) {
                    return "App was not installed from an approved source.";
                }
            }
        }

        // 4. Debuggable build flag check.
        if ((CHECK_MASK & FLAG_DEBUGGABLE) != 0) {
            ApplicationInfo ai = context.getApplicationInfo();
            if (ai != null && (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                return "Debuggable build detected.";
            }
        }

        // 5. Attached debugger check.
        if ((CHECK_MASK & FLAG_DEBUGGER) != 0) {
            if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
                return "Debugger connection detected.";
            }
        }

        return null;
    }

    private static boolean verifySigningCert(Context context, String expectedSha256Hex) {
        try {
            PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            Signature[] signatures = getSignatures(pm, pkg);
            if (signatures == null || signatures.length == 0) {
                return false;
            }
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature sig : signatures) {
                byte[] digest = md.digest(sig.toByteArray());
                String hex = toHexUpper(digest);
                if (expectedSha256Hex.equals(hex)) {
                    return true;
                }
            }
            return false;
        } catch (Throwable t) {
            Log.w(TAG, "Unable to read signing certificate: " + t.getMessage());
            return false;
        }
    }

    @SuppressWarnings("deprecation")
    private static Signature[] getSignatures(PackageManager pm, String pkg) throws PackageManager.NameNotFoundException {
        if (Build.VERSION.SDK_INT >= 28) {
            PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES);
            SigningInfo info = pi.signingInfo;
            if (info == null) {
                return null;
            }
            return info.hasMultipleSigners()
                    ? info.getApkContentsSigners()
                    : info.getSigningCertificateHistory();
        }
        PackageInfo pi = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES);
        return pi.signatures;
    }

    @SuppressWarnings("deprecation")
    private static String getInstallerPackage(Context context) {
        try {
            PackageManager pm = context.getPackageManager();
            String pkg = context.getPackageName();
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo info = pm.getInstallSourceInfo(pkg);
                return info.getInstallingPackageName();
            }
            return pm.getInstallerPackageName(pkg);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void handleViolation(final Context context, final String reason) {
        Log.e(TAG, "Integrity check failed: " + reason);
        final String mode = RESPONSE_MODE == null ? "warn" : RESPONSE_MODE.toLowerCase();

        if ("warn".equals(mode)) {
            if (REPORTED.compareAndSet(false, true)) {
                runOnMain(() -> Toast.makeText(
                        context.getApplicationContext(),
                        "Integrity warning: " + reason,
                        Toast.LENGTH_LONG
                ).show());
            }
            return;
        }

        if ("dialog".equals(mode) && context instanceof Activity) {
            final Activity activity = (Activity) context;
            runOnMain(() -> {
                if (!activity.isFinishing()) {
                    new AlertDialog.Builder(activity)
                            .setTitle("Integrity Check Failed")
                            .setMessage(reason + "\nPlease install the official unmodified version.")
                            .setCancelable(false)
                            .setPositiveButton("Exit", (d, w) -> terminate(activity))
                            .show();
                }
            });
            return;
        }

        if ("exit".equals(mode)) {
            terminate(context instanceof Activity ? (Activity) context : null);
        }
    }

    private static void terminate(Activity activity) {
        try {
            if (activity != null) {
                activity.finishAffinity();
            }
        } catch (Throwable ignored) {
        }
        Process.killProcess(Process.myPid());
    }

    private static void runOnMain(Runnable action) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            action.run();
        } else {
            new Handler(Looper.getMainLooper()).post(action);
        }
    }

    private static String decode(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            return "";
        }
        try {
            byte[] raw = Base64.decode(encoded, Base64.NO_WRAP);
            int key = XOR_KEY & 0xFF;
            for (int i = 0; i < raw.length; i++) {
                raw[i] = (byte) ((raw[i] & 0xFF) ^ ((key + i) & 0xFF));
            }
            return new String(raw, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            return "";
        }
    }

    private static String toHexUpper(byte[] bytes) {
        char[] hexChars = "0123456789ABCDEF".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hexChars[v >>> 4];
            out[i * 2 + 1] = hexChars[v & 0x0F];
        }
        return new String(out);
    }
}
