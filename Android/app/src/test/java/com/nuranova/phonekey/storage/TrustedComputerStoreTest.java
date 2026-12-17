package com.nuranova.phonekey.storage;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import android.content.Context;
import android.content.SharedPreferences;

import com.nuranova.phonekey.model.PairedComputer;

import org.junit.Before;
import org.junit.Test;

import java.util.HashMap;
import java.util.Map;

/**
 * Verifies locally pinned Windows computer trust rules and silent key-substitution protection.
 */
public class TrustedComputerStoreTest {

    private static final String FP_1 =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    private static final String FP_ROGUE =
            "11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF:11:22:33:44:55:66:77:88:99:00:AA:BB:CC:DD:EE:FF";

    private TrustedComputerStore store;

    @Before
    public void setUp() {
        Map<String, String> backing = new HashMap<>();
        SharedPreferences prefs = mock(SharedPreferences.class);
        SharedPreferences.Editor editor = mock(SharedPreferences.Editor.class);

        when(prefs.getString(anyString(), org.mockito.ArgumentMatchers.nullable(String.class)))
                .thenAnswer(inv -> backing.containsKey(inv.getArgument(0)) ? backing.get(inv.getArgument(0)) : inv.getArgument(1));
        when(prefs.edit()).thenReturn(editor);
        when(editor.putString(anyString(), org.mockito.ArgumentMatchers.nullable(String.class)))
                .thenAnswer(inv -> {
                    backing.put(inv.getArgument(0), inv.getArgument(1));
                    return editor;
                });
        when(editor.clear()).thenAnswer(inv -> {
            backing.clear();
            return editor;
        });

        Context ctx = mock(Context.class);
        when(ctx.getApplicationContext()).thenReturn(ctx);
        when(ctx.getSharedPreferences(anyString(), anyInt())).thenReturn(prefs);

        store = new TrustedComputerStore(ctx);
    }

    @Test
    public void pinApprovedComputer_persistsAndBlocksSilentPublicKeySubstitution() {
        PairedComputer laptop = new PairedComputer(
                "win_a0df4bf20cb4d14a", "Lenovo V14", FP_1,
                true, false, true, true, null, "2026-12-17T10:00:00.000Z"
        );
        store.pinApprovedComputer(laptop);

        PairedComputer loaded = store.getById("win_a0df4bf20cb4d14a");
        assertNotNull(loaded);
        assertEquals("Lenovo V14", loaded.getDisplayName());
        assertEquals(FP_1, loaded.getPublicKeyFingerprint());

        // Attempting to silently replace pinned fingerprint for the same device ID MUST throw SecurityException
        PairedComputer spoofed = new PairedComputer(
                "win_a0df4bf20cb4d14a", "Spoofed PC", FP_ROGUE,
                true, false, true, true, null, "2026-12-17T10:05:00.000Z"
        );
        assertThrows(SecurityException.class, () -> store.pinApprovedComputer(spoofed));

        // Explicit removal allows re-pairing cleanly
        store.remove("win_a0df4bf20cb4d14a");
        assertTrue(store.getAll().isEmpty());
        store.pinApprovedComputer(spoofed);
        assertEquals(FP_ROGUE, store.getById("win_a0df4bf20cb4d14a").getPublicKeyFingerprint());
    }
}
