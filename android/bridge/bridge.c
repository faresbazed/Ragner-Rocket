#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "_cgo_export.h"

// Byte arrays keep passwords and profile names in UTF-8 (JNI strings use
// modified UTF-8). Go allocates replies with C.CString; null means success.
static jbyteArray reply(JNIEnv *env, char *s) {
    if (!s) return NULL;
    jsize n = (jsize)strlen(s);
    jbyteArray bytes = (*env)->NewByteArray(env, n);
    if (bytes) (*env)->SetByteArrayRegion(env, bytes, 0, n, (jbyte *)s);
    free(s);
    return bytes;
}

#define METHOD(name) Java_com_ragnar_rocket_Native_##name
JNIEXPORT void JNICALL METHOD(begin)(JNIEnv *env, jclass type) { RRBegin(); }
JNIEXPORT jbyteArray JNICALL METHOD(start)(JNIEnv *env, jclass type, jbyteArray cfg) {
    jsize n = (*env)->GetArrayLength(env, cfg);
    jbyte *data = (*env)->GetByteArrayElements(env, cfg, NULL);
    if (!data) return NULL;
    char *err = RRStart(data, n);
    (*env)->ReleaseByteArrayElements(env, cfg, data, JNI_ABORT);
    return reply(env, err);
}
JNIEXPORT jbyteArray JNICALL METHOD(attach)(JNIEnv *env, jclass type, jint fd) {
    return reply(env, RRAttach(fd));
}
JNIEXPORT jboolean JNICALL METHOD(ping)(JNIEnv *env, jclass type, jint id) { return RRPing(id); }
JNIEXPORT jboolean JNICALL METHOD(autoPing)(JNIEnv *env, jclass type, jboolean enabled) { return RRAutoPing(enabled); }
JNIEXPORT jlong JNICALL METHOD(pingProfile)(JNIEnv *env, jclass type, jbyteArray cfg) {
    jsize n = (*env)->GetArrayLength(env, cfg);
    jbyte *data = (*env)->GetByteArrayElements(env, cfg, NULL);
    if (!data) return -1;
    jlong ms = RRPingProfile(data, n);
    (*env)->ReleaseByteArrayElements(env, cfg, data, JNI_ABORT);
    return ms;
}
JNIEXPORT jbyteArray JNICALL METHOD(importProfiles)(JNIEnv *env, jclass type, jbyteArray cfg) {
    jsize n = (*env)->GetArrayLength(env, cfg);
    jbyte *data = (*env)->GetByteArrayElements(env, cfg, NULL);
    if (!data) return NULL;
    char *replyJson = RRImport(data, n);
    (*env)->ReleaseByteArrayElements(env, cfg, data, JNI_ABORT);
    return reply(env, replyJson);
}
JNIEXPORT jbyteArray JNICALL METHOD(exportProfile)(JNIEnv *env, jclass type, jbyteArray cfg) {
    jsize n = (*env)->GetArrayLength(env, cfg);
    jbyte *data = (*env)->GetByteArrayElements(env, cfg, NULL);
    if (!data) return NULL;
    char *replyJson = RRExport(data, n);
    (*env)->ReleaseByteArrayElements(env, cfg, data, JNI_ABORT);
    return reply(env, replyJson);
}
JNIEXPORT jbyteArray JNICALL METHOD(stats)(JNIEnv *env, jclass type) { return reply(env, RRStats()); }
JNIEXPORT void JNICALL METHOD(cancel)(JNIEnv *env, jclass type) { RRCancel(); }
JNIEXPORT void JNICALL METHOD(end)(JNIEnv *env, jclass type) { RREnd(); }
