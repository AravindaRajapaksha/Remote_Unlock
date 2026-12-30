package com.nuranova.phonekey.ui;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.camera.core.Camera;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.core.content.ContextCompat;

import com.google.common.util.concurrent.ListenableFuture;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.ActivityQrScannerBinding;

import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Offline native CameraX + pure-Java ZXing QR code scanner for scanning short-lived Windows
 * pairing QR codes. Handles runtime CAMERA permission, torch toggle, and clean cancellation.
 */
public final class QrScannerActivity extends AppCompatActivity {

    public static final String EXTRA_QR_PAYLOAD = "extra_qr_payload";

    private ActivityQrScannerBinding binding;
    private ExecutorService cameraExecutor;
    private final AtomicBoolean deliveredResult = new AtomicBoolean(false);
    @Nullable private Camera activeCamera;
    private boolean torchEnabled = false;

    private final ActivityResultLauncher<String> cameraPermissionLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestPermission(), granted -> {
                if (granted) {
                    startCamera();
                } else {
                    Toast.makeText(this, R.string.camera_permission_denied, Toast.LENGTH_LONG).show();
                    setResult(RESULT_CANCELED);
                    finish();
                }
            });

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivityQrScannerBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        cameraExecutor = Executors.newSingleThreadExecutor();

        binding.btnCancelScan.setOnClickListener(v -> {
            setResult(RESULT_CANCELED);
            finish();
        });

        binding.btnToggleTorch.setOnClickListener(v -> {
            if (activeCamera != null && activeCamera.getCameraInfo().hasFlashUnit()) {
                torchEnabled = !torchEnabled;
                activeCamera.getCameraControl().enableTorch(torchEnabled);
                binding.btnToggleTorch.setText(torchEnabled ? "Flashlight Off" : "Flashlight");
            }
        });

        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED) {
            startCamera();
        } else {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA);
        }
    }

    private void startCamera() {
        ListenableFuture<ProcessCameraProvider> providerFuture = ProcessCameraProvider.getInstance(this);
        providerFuture.addListener(() -> {
            try {
                ProcessCameraProvider cameraProvider = providerFuture.get();
                Preview preview = new Preview.Builder().build();
                preview.setSurfaceProvider(binding.cameraPreviewView.getSurfaceProvider());

                ImageAnalysis analysis = new ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build();
                analysis.setAnalyzer(cameraExecutor, new QrFrameAnalyzer());

                cameraProvider.unbindAll();
                activeCamera = cameraProvider.bindToLifecycle(
                        this,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                );
            } catch (Exception e) {
                binding.tvScannerStatus.setText("Camera unavailable: " + e.getMessage());
            }
        }, ContextCompat.getMainExecutor(this));
    }

    private final class QrFrameAnalyzer implements ImageAnalysis.Analyzer {

        private final MultiFormatReader reader;

        QrFrameAnalyzer() {
            reader = new MultiFormatReader();
            Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
            hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
            reader.setHints(hints);
        }

        @Override
        public void analyze(@NonNull ImageProxy image) {
            if (deliveredResult.get()) {
                image.close();
                return;
            }
            try {
                ImageProxy.PlaneProxy[] planes = image.getPlanes();
                if (planes.length == 0) {
                    return;
                }
                ByteBuffer buffer = planes[0].getBuffer();
                int width = image.getWidth();
                int height = image.getHeight();
                int rowStride = planes[0].getRowStride();
                int pixelStride = planes[0].getPixelStride();

                byte[] luminance = extractTightLuminance(buffer, width, height, rowStride, pixelStride);
                PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                        luminance, width, height, 0, 0, width, height, false
                );
                BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
                Result result = reader.decodeWithState(bitmap);

                if (result != null && result.getText() != null && !result.getText().trim().isEmpty()) {
                    if (deliveredResult.compareAndSet(false, true)) {
                        String payload = result.getText().trim();
                        runOnUiThread(() -> {
                            Intent out = new Intent();
                            out.putExtra(EXTRA_QR_PAYLOAD, payload);
                            setResult(RESULT_OK, out);
                            finish();
                        });
                    }
                }
            } catch (NotFoundException ignored) {
                // No QR code in this frame; continue scanning
            } catch (Exception ignored) {
                // Keep scanning safely
            } finally {
                reader.reset();
                image.close();
            }
        }
    }

    @NonNull
    static byte[] extractTightLuminance(
            @NonNull ByteBuffer buffer,
            int width,
            int height,
            int rowStride,
            int pixelStride
    ) {
        ByteBuffer dup = buffer.duplicate();
        dup.rewind();
        int remaining = dup.remaining();
        if (rowStride == width && pixelStride == 1 && remaining >= width * height) {
            byte[] tight = new byte[width * height];
            dup.get(tight);
            return tight;
        }
        byte[] raw = new byte[remaining];
        dup.get(raw);
        byte[] tight = new byte[width * height];
        int effectivePixelStride = Math.max(1, pixelStride);
        int effectiveRowStride = Math.max(width * effectivePixelStride, rowStride);
        for (int row = 0; row < height; row++) {
            int srcRowStart = row * effectiveRowStride;
            int dstRowStart = row * width;
            if (srcRowStart >= raw.length) {
                break;
            }
            if (effectivePixelStride == 1) {
                int copyLen = Math.min(width, raw.length - srcRowStart);
                System.arraycopy(raw, srcRowStart, tight, dstRowStart, copyLen);
            } else {
                for (int col = 0; col < width; col++) {
                    int idx = srcRowStart + col * effectivePixelStride;
                    if (idx >= raw.length) {
                        break;
                    }
                    tight[dstRowStart + col] = raw[idx];
                }
            }
        }
        return tight;
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (cameraExecutor != null) {
            cameraExecutor.shutdown();
        }
    }
}
