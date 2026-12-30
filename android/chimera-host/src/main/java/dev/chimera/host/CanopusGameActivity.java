package dev.chimera.host;

import android.content.res.AssetManager;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.InputDevice;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.RelativeLayout;
import android.widget.TextView;

import org.libsdl.app.SDLActivity;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Canopus v2.8 SDL2 / SDL2_mixer Android host activity.
 *
 * Extracts bundled game assets from the APK into getFilesDir() before SDL_main
 * runs so Canopus-translated x86-64 guest code (Linux ELF or Windows PE32+) can
 * open them via standard fopen()/SDL_RWFromFile(), loads native arm64-v8a SDL2
 * and SDL2_mixer, overlays translucent multi-touch controls with per-pointer ID
 * tracking (supporting simultaneous movement, firing, weapon switching, menu
 * confirmation, and pause), and passes physical Android gamepads directly to SDL2.
 */
public class CanopusGameActivity extends SDLActivity {
    private static final String TAG = "CanopusGameActivity";
    private static final Set<String> ANDROID_SYSTEM_ASSET_DIRS = new HashSet<>(
        Arrays.asList("images", "webkit", "kioskmode", "databases")
    );

    private final List<TouchKeyBinding> mTouchBindings = new ArrayList<>();

    private static final class TouchKeyBinding {
        final TextView view;
        final int keyCode;
        final GradientDrawable normalBg;
        final GradientDrawable activeBg;
        int activePointerId = MotionEvent.INVALID_POINTER_ID;

        TouchKeyBinding(TextView view, int keyCode, GradientDrawable normalBg, GradientDrawable activeBg) {
            this.view = view;
            this.keyCode = keyCode;
            this.normalBg = normalBg;
            this.activeBg = activeBg;
        }

        void press(int pointerId) {
            if (activePointerId == MotionEvent.INVALID_POINTER_ID) {
                activePointerId = pointerId;
                view.setBackground(activeBg);
                SDLActivity.onNativeKeyDown(keyCode);
            }
        }

        void release() {
            if (activePointerId != MotionEvent.INVALID_POINTER_ID) {
                activePointerId = MotionEvent.INVALID_POINTER_ID;
                view.setBackground(normalBg);
                SDLActivity.onNativeKeyUp(keyCode);
            }
        }
    }

    @Override
    protected String[] getLibraries() {
        List<String> libs = new ArrayList<>();
        libs.add("SDL2");
        if (hasBundledLibrary("libSDL2_mixer.so", "SDL2_mixer")) {
            libs.add("SDL2_mixer");
        }
        libs.add("canopus_host");
        return libs.toArray(new String[0]);
    }

    private boolean hasBundledLibrary(String soname, String libName) {
        try {
            String nativeDir = getApplicationInfo().nativeLibraryDir;
            if (nativeDir != null && new File(nativeDir, soname).exists()) {
                return true;
            }
            ClassLoader cl = getClassLoader();
            if (cl instanceof dalvik.system.BaseDexClassLoader) {
                if (((dalvik.system.BaseDexClassLoader) cl).findLibrary(libName) != null) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    @Override
    protected String getMainFunction() {
        return "SDL_main";
    }

    @Override
    protected String[] getArguments() {
        return new String[] {
            getFilesDir().getAbsolutePath(),
            getPackageName()
        };
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        extractAssetsToFilesDir();
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        super.onCreate(savedInstanceState);
        applyImmersiveFullscreen();
        if (!mBrokenLibraries && mLayout != null) {
            attachTouchControls();
        }
    }

    @Override
    protected void onPause() {
        releaseAllTouchKeys();
        super.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        applyImmersiveFullscreen();
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            applyImmersiveFullscreen();
        } else {
            releaseAllTouchKeys();
        }
    }

    @Override
    public boolean onKeyDown(int keyCode, KeyEvent event) {
        if (isGamepadSource(event.getSource())) {
            return super.onKeyDown(keyCode, event);
        }
        return super.onKeyDown(keyCode, event);
    }

    @Override
    public boolean onKeyUp(int keyCode, KeyEvent event) {
        if (isGamepadSource(event.getSource())) {
            return super.onKeyUp(keyCode, event);
        }
        return super.onKeyUp(keyCode, event);
    }

    @Override
    public boolean onGenericMotionEvent(MotionEvent event) {
        if (isGamepadSource(event.getSource())) {
            return super.onGenericMotionEvent(event);
        }
        return super.onGenericMotionEvent(event);
    }

    private static boolean isGamepadSource(int source) {
        return (source & InputDevice.SOURCE_GAMEPAD) == InputDevice.SOURCE_GAMEPAD
            || (source & InputDevice.SOURCE_JOYSTICK) == InputDevice.SOURCE_JOYSTICK
            || (source & InputDevice.SOURCE_DPAD) == InputDevice.SOURCE_DPAD;
    }

    private void releaseAllTouchKeys() {
        for (TouchKeyBinding b : mTouchBindings) {
            b.release();
        }
    }

    private void applyImmersiveFullscreen() {
        View decor = getWindow().getDecorView();
        decor.setSystemUiVisibility(
            View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                | View.SYSTEM_UI_FLAG_FULLSCREEN
                | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
        );
    }

    private String computePackageStamp() {
        try {
            android.content.pm.PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            return pi.versionCode + ":" + pi.lastUpdateTime;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private boolean isAssetStampCurrent(File stampFile, String expectedStamp) {
        if (expectedStamp == null || !stampFile.isFile()) {
            return false;
        }
        try (InputStream in = new java.io.FileInputStream(stampFile)) {
            byte[] buf = new byte[128];
            int n = in.read(buf);
            if (n <= 0) {
                return false;
            }
            String existing = new String(buf, 0, n, "UTF-8").trim();
            return expectedStamp.equals(existing);
        } catch (IOException ignored) {
            return false;
        }
    }

    private void writeAssetStamp(File stampFile, String stamp) {
        if (stamp == null) {
            return;
        }
        try (OutputStream out = new FileOutputStream(stampFile)) {
            out.write(stamp.getBytes("UTF-8"));
        } catch (IOException e) {
            Log.w(TAG, "Failed to write asset stamp", e);
        }
    }

    private void extractAssetsToFilesDir() {
        File root = getFilesDir();
        File logsDir = new File(root, "logs");
        if (!logsDir.exists() && !logsDir.mkdirs()) {
            Log.w(TAG, "Failed to create logs dir: " + logsDir.getAbsolutePath());
        }
        String stamp = computePackageStamp();
        File stampFile = new File(root, ".canopus_assets_stamp");
        if (isAssetStampCurrent(stampFile, stamp)) {
            Log.i(TAG, "Assets already extracted for stamp " + stamp);
            return;
        }
        AssetManager am = getAssets();
        Set<String> topEntries = new HashSet<>();
        // Extract all top-level bundled game asset trees (e.g. graphics/, sounds/, music/,
        // missions/, dogfights/, data/, or star's assets/img/fonts/audio) recursively.
        try {
            String[] top = am.list("");
            if (top != null) {
                for (String entry : top) {
                    if (entry == null || entry.isEmpty() || ANDROID_SYSTEM_ASSET_DIRS.contains(entry)) {
                        continue;
                    }
                    topEntries.add(entry);
                    copyAssetTree(am, entry, new File(root, entry));
                }
            }
        } catch (IOException e) {
            Log.w(TAG, "Failed to list top-level APK assets", e);
        }
        // Preserve star APK layout compatibility where img/fonts/audio may also be looked up under assets/.
        if (topEntries.contains("img")) {
            copyAssetTree(am, "img", new File(root, "assets/img"));
        }
        if (topEntries.contains("fonts")) {
            copyAssetTree(am, "fonts", new File(root, "assets/fonts"));
        }
        if (topEntries.contains("audio")) {
            copyAssetTree(am, "audio", new File(root, "assets/audio"));
        }
        writeAssetStamp(stampFile, stamp);
    }

    private void copyAssetTree(AssetManager am, String assetPath, File dest) {
        String[] children;
        try {
            children = am.list(assetPath);
        } catch (IOException e) {
            Log.w(TAG, "Failed to list asset path " + assetPath, e);
            return;
        }
        if (children == null || children.length == 0) {
            copyAssetFile(am, assetPath, dest);
            return;
        }
        if (!dest.exists() && !dest.mkdirs()) {
            Log.w(TAG, "Failed to mkdir " + dest.getAbsolutePath());
            return;
        }
        for (String child : children) {
            copyAssetTree(am, assetPath + "/" + child, new File(dest, child));
        }
    }

    private void copyAssetFile(AssetManager am, String assetPath, File dest) {
        File parent = dest.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            Log.w(TAG, "Failed to mkdir parent " + parent.getAbsolutePath());
            return;
        }
        try (InputStream in = am.open(assetPath);
             OutputStream out = new FileOutputStream(dest)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) out.write(buf, 0, n);
            }
        } catch (IOException ignored) {
            // Non-existent optional directory or empty dir probe.
        }
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }

    private TextView makeKeyButton(String label, final int keyCode, int widthDp, int heightDp, int bgColor, int pressedColor) {
        final TextView btn = new TextView(this);
        btn.setText(label);
        btn.setTextColor(Color.argb(235, 255, 255, 255));
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, label.length() > 1 ? 12f : 22f);
        btn.setGravity(Gravity.CENTER);
        btn.setClickable(true);
        btn.setFocusable(false);

        final GradientDrawable normalBg = new GradientDrawable();
        normalBg.setShape(GradientDrawable.RECTANGLE);
        normalBg.setCornerRadius(dp(14));
        normalBg.setColor(bgColor);
        normalBg.setStroke(dp(1), Color.argb(110, 255, 255, 255));

        final GradientDrawable activeBg = new GradientDrawable();
        activeBg.setShape(GradientDrawable.RECTANGLE);
        activeBg.setCornerRadius(dp(14));
        activeBg.setColor(pressedColor);
        activeBg.setStroke(dp(2), Color.argb(220, 255, 255, 255));

        btn.setBackground(normalBg);
        btn.setMinimumWidth(dp(widthDp));
        btn.setMinimumHeight(dp(heightDp));

        final TouchKeyBinding binding = new TouchKeyBinding(btn, keyCode, normalBg, activeBg);
        mTouchBindings.add(binding);

        btn.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, MotionEvent event) {
                int action = event.getActionMasked();
                int idx = event.getActionIndex();
                int pointerId = event.getPointerId(idx);
                if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_POINTER_DOWN) {
                    binding.press(pointerId);
                    return true;
                } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_POINTER_UP) {
                    if (pointerId == binding.activePointerId || action == MotionEvent.ACTION_UP) {
                        binding.release();
                    }
                    return true;
                } else if (action == MotionEvent.ACTION_CANCEL) {
                    binding.release();
                    return true;
                }
                return true;
            }
        });
        return btn;
    }

    private void attachTouchControls() {
        FrameLayout overlay = new FrameLayout(this);

        // Bottom-left D-pad (Up / Down / Left / Right) supporting simultaneous multi-touch
        FrameLayout dpad = new FrameLayout(this);
        int cell = dp(56);
        int gap = dp(6);
        int dpadW = cell * 3 + gap * 2;
        int dpadH = cell * 3 + gap * 2;

        int dpadBg = Color.argb(72, 20, 32, 48);
        int dpadHi = Color.argb(155, 70, 145, 255);

        TextView up = makeKeyButton("\u25B2", KeyEvent.KEYCODE_DPAD_UP, 56, 56, dpadBg, dpadHi);
        FrameLayout.LayoutParams upLp = new FrameLayout.LayoutParams(cell, cell);
        upLp.leftMargin = cell + gap;
        upLp.topMargin = 0;
        dpad.addView(up, upLp);

        TextView down = makeKeyButton("\u25BC", KeyEvent.KEYCODE_DPAD_DOWN, 56, 56, dpadBg, dpadHi);
        FrameLayout.LayoutParams downLp = new FrameLayout.LayoutParams(cell, cell);
        downLp.leftMargin = cell + gap;
        downLp.topMargin = (cell + gap) * 2;
        dpad.addView(down, downLp);

        TextView left = makeKeyButton("\u25C0", KeyEvent.KEYCODE_DPAD_LEFT, 56, 56, dpadBg, dpadHi);
        FrameLayout.LayoutParams leftLp = new FrameLayout.LayoutParams(cell, cell);
        leftLp.leftMargin = 0;
        leftLp.topMargin = cell + gap;
        dpad.addView(left, leftLp);

        TextView right = makeKeyButton("\u25B6", KeyEvent.KEYCODE_DPAD_RIGHT, 56, 56, dpadBg, dpadHi);
        FrameLayout.LayoutParams rightLp = new FrameLayout.LayoutParams(cell, cell);
        rightLp.leftMargin = (cell + gap) * 2;
        rightLp.topMargin = cell + gap;
        dpad.addView(right, rightLp);

        FrameLayout.LayoutParams dpadContainerLp = new FrameLayout.LayoutParams(dpadW, dpadH, Gravity.BOTTOM | Gravity.START);
        dpadContainerLp.leftMargin = dp(20);
        dpadContainerLp.bottomMargin = dp(18);
        overlay.addView(dpad, dpadContainerLp);

        // Bottom-right FIRE button (Space / Enter primary action)
        TextView fire = makeKeyButton(
            "FIRE",
            KeyEvent.KEYCODE_SPACE,
            92,
            74,
            Color.argb(95, 220, 68, 42),
            Color.argb(185, 255, 110, 60)
        );
        FrameLayout.LayoutParams fireLp = new FrameLayout.LayoutParams(dp(92), dp(74), Gravity.BOTTOM | Gravity.END);
        fireLp.rightMargin = dp(24);
        fireLp.bottomMargin = dp(28);
        overlay.addView(fire, fireLp);

        // Weapon Switch / Secondary action (Tab / Right Shift)
        TextView switchBtn = makeKeyButton(
            "SWITCH",
            KeyEvent.KEYCODE_ENTER,
            78,
            52,
            Color.argb(85, 42, 128, 210),
            Color.argb(180, 90, 180, 255)
        );
        FrameLayout.LayoutParams switchLp = new FrameLayout.LayoutParams(dp(78), dp(52), Gravity.BOTTOM | Gravity.END);
        switchLp.rightMargin = dp(126);
        switchLp.bottomMargin = dp(38);
        overlay.addView(switchBtn, switchLp);

        // Top-right Pause (P) and Menu/Esc (ESC) buttons
        TextView pause = makeKeyButton(
            "PAUSE",
            KeyEvent.KEYCODE_P,
            74,
            38,
            Color.argb(72, 24, 24, 24),
            Color.argb(160, 120, 120, 120)
        );
        FrameLayout.LayoutParams pauseLp = new FrameLayout.LayoutParams(dp(74), dp(38), Gravity.TOP | Gravity.END);
        pauseLp.topMargin = dp(14);
        pauseLp.rightMargin = dp(92);
        overlay.addView(pause, pauseLp);

        TextView esc = makeKeyButton(
            "ESC",
            KeyEvent.KEYCODE_ESCAPE,
            64,
            38,
            Color.argb(72, 24, 24, 24),
            Color.argb(160, 180, 60, 60)
        );
        FrameLayout.LayoutParams escLp = new FrameLayout.LayoutParams(dp(64), dp(38), Gravity.TOP | Gravity.END);
        escLp.topMargin = dp(14);
        escLp.rightMargin = dp(18);
        overlay.addView(esc, escLp);

        RelativeLayout.LayoutParams overlayLp = new RelativeLayout.LayoutParams(
            RelativeLayout.LayoutParams.MATCH_PARENT,
            RelativeLayout.LayoutParams.MATCH_PARENT
        );
        mLayout.addView(overlay, overlayLp);
    }
}
