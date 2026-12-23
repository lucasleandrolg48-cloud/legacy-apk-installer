package br.legacyinstaller;

import android.os.ParcelFileDescriptor;

interface IInstallService {
    String install(in ParcelFileDescriptor apk, long size, boolean bypassTargetSdk) = 1;
    void destroy() = 16777114;
}
