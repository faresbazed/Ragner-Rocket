package com.ragnar.rocket;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONArray;
import org.json.JSONObject;

final class Profiles {
    private static final String ALIAS = "ragnar.profiles.v1";

    private static SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (store.containsAlias(ALIAS)) return (SecretKey)store.getKey(ALIAS, null);
        if (!create) throw new IllegalStateException();
        KeyGenerator gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        gen.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return gen.generateKey();
    }

    static synchronized JSONArray update(Context context, String op, JSONObject profile) throws Exception {
        AtomicFile file = new AtomicFile(new File(context.getNoBackupFilesDir(), "profiles.v1"));
        JSONArray saved = new JSONArray();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] data;
        try { data = file.readFully(); }
        catch (java.io.FileNotFoundException missing) { data = null; }
        if (data != null) {
            cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, data, 0, 12));
            saved = new JSONArray(new String(cipher.doFinal(data, 12, data.length - 12), StandardCharsets.UTF_8));
        }
        if (op.equals("profiles")) return saved;
        String name = profile.getString("name").trim();
        if (name.isEmpty() || name.length() > 40) throw new IllegalArgumentException();
        JSONArray next = new JSONArray();
        if (op.equals("save")) next.put(profile.put("name", name));
        for (int i = 0; i < saved.length(); ++i) {
            JSONObject item = saved.getJSONObject(i);
            if (!name.equalsIgnoreCase(item.getString("name"))) next.put(item);
        }
        if (next.length() > 50) throw new IllegalStateException();
        cipher.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] encrypted = cipher.doFinal(next.toString().getBytes(StandardCharsets.UTF_8));
        FileOutputStream out = file.startWrite();
        try {
            out.write(cipher.getIV());
            out.write(encrypted);
            file.finishWrite(out);
        } catch (Exception e) {
            file.failWrite(out);
            throw e;
        }
        return next;
    }
}
