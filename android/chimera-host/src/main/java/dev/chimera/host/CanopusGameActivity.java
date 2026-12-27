package dev.chimera.host;

import android.content.res.AssetManager;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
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

/**
 * Canopus v2.4 SDL2 Android host activity.
 *
 * Extracts bundled game BMP/audio assets from the APK into getFilesDir()
 * before SDL_main runs so Canopus-translated x86-64 guest code can open them
 * via standard fopen()/SDL_RWFromFile(), and overlays translucent multi-touch
 * controls dispatching real Android KeyEvents into SDLActivity.
 */
public class CanopusGameActivity extends SDLActivity {
    private static final String TAG = "CanopusGameActivity";

    @Override
    protected String[] getLibraries() {
        return new String[] {
            "SDL2",
            "canopus_host"
        };
    }

    @Override
    protected String getMainFunction() {
        return "SDL_main";
    }

    @Override
    protected String[] getArguments() {
        return new String[] {
            getFilesDir().getAbsolutePath()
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
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            applyImmersiveFullscreen();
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

    private void extractAssetsToFilesDir() {
        File root = getFilesDir();
        File logsDir = new File(root, "logs");
        if (!logsDir.exists() && !logsDir.mkdirs()) {
            Log.w(TAG, "Failed to create logs dir: " + logsDir.getAbsolutePath());
        }
        AssetManager am = getAssets();
        String[] roots = new String[] { "assets" };
        for (String r : roots) {
            copyAssetTree(am, r, new File(root, r));
        }
        // Also support APK layouts where img/ and fonts/ sit directly under assets/.
        copyAssetTree(am, "img", new File(root, "assets/img"));
        copyAssetTree(am, "fonts", new File(root, "assets/fonts"));
        copyAssetTree(am, "audio", new File(root, "assets/audio"));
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
            Log.i(TAG, "Extracted asset " + assetPath + " -> " + dest.getAbsolutePath());
        } catch (IOException ignored) {
            // Non-existent optional directory (e.g. audio/) or empty dir probe.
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
        btn.setTextSize(TypedValue.COMPLEX_UNIT_SP, label.length() > 1 ? 13f : 22f);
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

        btn.setOnTouchListener(new View.OnTouchListener() {
            private boolean isDown = false;

            @Override
            public boolean onTouch(View v, MotionEvent event) {
                int action = event.getActionMasked();
                if (action == MotionEvent.ACTION_DOWN || action == MotionEvent.ACTION_POINTER_DOWN) {
                    if (!isDown) {
                        isDown = true;
                        btn.setBackground(activeBg);
                        SDLActivity.onNativeKeyDown(keyCode);
                    }
                    return true;
                } else if (action == MotionEvent.ACTION_UP
                        || action == MotionEvent.ACTION_CANCEL) {
                    if (isDown) {
                        isDown = false;
                        btn.setBackground(normalBg);
                        SDLActivity.onNativeKeyUp(keyCode);
                    }
                    return true;
                }
                return true;
            }
        });
        return btn;
    }

    private void attachTouchControls() {
        FrameLayout overlay = new FrameLayout(this);

        // Bottom-left D-pad (Up / Down / Left / Right)
        FrameLayout dpad = new FrameLayout(this);
        int cell = dp(58);
        int gap = dp(6);
        int dpadW = cell * 3 + gap * 2;
        int dpadH = cell * 3 + gap * 2;

        int dpadBg = Color.argb(72, 20, 32, 48);
        int dpadHi = Color.argb(155, 70, 145, 255);

        TextView up = makeKeyButton("\u25B2", KeyEvent.KEYCODE_DPAD_UP, 58, 58, dpadBg, dpadHi);
        FrameLayout.LayoutParams upLp = new FrameLayout.LayoutParams(cell, cell);
        upLp.leftMargin = cell + gap;
        upLp.topMargin = 0;
        dpad.addView(up, upLp);

        TextView down = makeKeyButton("\u25BC", KeyEvent.KEYCODE_DPAD_DOWN, 58, 58, dpadBg, dpadHi);
        FrameLayout.LayoutParams downLp = new FrameLayout.LayoutParams(cell, cell);
        downLp.leftMargin = cell + gap;
        downLp.topMargin = (cell + gap) * 2;
        dpad.addView(down, downLp);

        TextView left = makeKeyButton("\u25C0", KeyEvent.KEYCODE_DPAD_LEFT, 58, 58, dpadBg, dpadHi);
        FrameLayout.LayoutParams leftLp = new FrameLayout.LayoutParams(cell, cell);
        leftLp.leftMargin = 0;
        leftLp.topMargin = cell + gap;
        dpad.addView(left, leftLp);

        TextView right = makeKeyButton("\u25B6", KeyEvent.KEYCODE_DPAD_RIGHT, 58, 58, dpadBg, dpadHi);
        FrameLayout.LayoutParams rightLp = new FrameLayout.LayoutParams(cell, cell);
        rightLp.leftMargin = (cell + gap) * 2;
        rightLp.topMargin = cell + gap;
        dpad.addView(right, rightLp);

        FrameLayout.LayoutParams dpadContainerLp = new FrameLayout.LayoutParams(dpadW, dpadH, Gravity.BOTTOM | Gravity.START);
        dpadContainerLp.leftMargin = dp(20);
        dpadContainerLp.bottomMargin = dp(18);
        overlay.addView(dpad, dpadContainerLp);

        // Bottom-right FIRE button (Space)
        TextView fire = makeKeyButton(
            "FIRE",
            KeyEvent.KEYCODE_SPACE,
            96,
            78,
            Color.argb(95, 220, 68, 42),
            Color.argb(185, 255, 110, 60)
        );
        FrameLayout.LayoutParams fireLp = new FrameLayout.LayoutParams(dp(96), dp(78), Gravity.BOTTOM | Gravity.END);
        fireLp.rightMargin = dp(28);
        fireLp.bottomMargin = dp(32);
        overlay.addView(fire, fireLp);

        // Top-right Pause (P) and Esc buttons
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
