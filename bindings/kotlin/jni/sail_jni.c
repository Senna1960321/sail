/*
 * sail's C ABI for the JVM (Android, and a desktop JVM for tests): what
 * io.github.peakpassvpn.sail.Native declares, each a call of sail.h.
 *
 * - A call that fails throws SailException(code, message).
 * - Callbacks run on sail's threads; each attaches to the JVM the first
 *   time and detaches when the thread ends.
 * - The Kotlin objects sail calls back are held as global references,
 *   deleted when sail releases their context.
 * - Strings cross JNI via UTF-16 (GetStringChars / NewString) transcoded to
 *   and from standard UTF-8 in C, avoiding Modified UTF-8 incompatibilities
 *   with supplementary code points (such as 4-byte emoji) and NUL bytes.
 */

#include <jni.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sail.h"

static JavaVM *vm;
static pthread_key_t attached;
static jclass exception_class;
static jmethodID exception_init;
static jmethodID on_event;
static jmethodID on_release;
static jmethodID protect_socket;
static jmethodID open_tun;
static jmethodID service_stop;
static jmethodID service_reload;
static jmethodID find_owner;

static void detach(void *unused) {
    (void)unused;
    (*vm)->DetachCurrentThread(vm);
}

/* The JNIEnv of this thread, attached when it is one of sail's. */
static JNIEnv *env_here(void) {
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK) {
        return env;
    }
#ifdef __ANDROID__
    if ((*vm)->AttachCurrentThreadAsDaemon(vm, &env, NULL) != JNI_OK) {
#else
    if ((*vm)->AttachCurrentThreadAsDaemon(vm, (void **)&env, NULL) != JNI_OK) {
#endif
        return NULL;
    }
    pthread_setspecific(attached, (void *)1);
    return env;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *jvm, void *reserved) {
    (void)reserved;
    vm = jvm;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || !env) {
        return JNI_ERR;
    }
    if (pthread_key_create(&attached, detach) != 0) {
        return JNI_ERR;
    }

    jclass local = (*env)->FindClass(env, "io/github/peakpassvpn/sail/SailException");
    jclass sink = NULL;
    jclass platform = NULL;
    if (!local) goto fail;
    exception_class = (*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    local = NULL;
    if (!exception_class) goto fail;

    exception_init = (*env)->GetMethodID(env, exception_class, "<init>", "(ILjava/lang/String;)V");
    if (!exception_init) goto fail;

    sink = (*env)->FindClass(env, "io/github/peakpassvpn/sail/EventSink");
    if (!sink) goto fail;
    on_event = (*env)->GetMethodID(env, sink, "onEvent", "(ILjava/lang/String;)V");
    on_release = (*env)->GetMethodID(env, sink, "onRelease", "()V");
    (*env)->DeleteLocalRef(env, sink);
    sink = NULL;
    if (!on_event || !on_release) goto fail;

    platform = (*env)->FindClass(env, "io/github/peakpassvpn/sail/PlatformBridge");
    if (!platform) goto fail;
    protect_socket = (*env)->GetMethodID(env, platform, "protectSocket", "(I)Z");
    open_tun = (*env)->GetMethodID(env, platform, "openTun", "(Ljava/lang/String;)I");
    service_stop = (*env)->GetMethodID(env, platform, "serviceStop", "()I");
    service_reload = (*env)->GetMethodID(env, platform, "serviceReload", "()I");
    find_owner = (*env)->GetMethodID(env, platform, "findConnectionOwner", "(Ljava/lang/String;)Ljava/lang/String;");
    (*env)->DeleteLocalRef(env, platform);
    platform = NULL;
    if (!protect_socket || !open_tun || !service_stop || !service_reload || !find_owner) goto fail;

    return JNI_VERSION_1_6;

fail:
    if (local) (*env)->DeleteLocalRef(env, local);
    if (sink) (*env)->DeleteLocalRef(env, sink);
    if (platform) (*env)->DeleteLocalRef(env, platform);
    if (exception_class) {
        (*env)->DeleteGlobalRef(env, exception_class);
        exception_class = NULL;
    }
    pthread_key_delete(attached);
    return JNI_ERR;
}

static void throw_oom(JNIEnv *env) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jclass oom = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
    if (oom) {
        (*env)->ThrowNew(env, oom, "native string allocation failed");
        (*env)->DeleteLocalRef(env, oom);
    }
}

/* Converts a NUL-terminated standard UTF-8 string into a JVM UTF-16 jstring.
 * Returns NULL with an exception pending on allocation failure. */
static jstring utf8_to_jstring(JNIEnv *env, const char *s) {
    if (!s) {
        s = "";
    }
    size_t utf8_len = strlen(s);
    if (utf8_len == 0) {
        const jchar empty = 0;
        return (*env)->NewString(env, &empty, 0);
    }
    if (utf8_len > (size_t)INT32_MAX) {
        throw_oom(env);
        return NULL;
    }

    jchar stack_buf[256] = {0};
    jchar *buf = stack_buf;
    if (utf8_len > 256) {
        buf = (jchar *)malloc(utf8_len * sizeof(jchar));
        if (!buf) {
            throw_oom(env);
            return NULL;
        }
    }

    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    size_t out = 0;
    while (i < utf8_len) {
        unsigned char b0 = p[i];
        if (b0 < 0x80) {
            buf[out++] = (jchar)b0;
            i += 1;
        } else if (b0 >= 0xC2 && b0 <= 0xDF) {
            if (i + 1 < utf8_len && (p[i + 1] & 0xC0) == 0x80) {
                uint32_t cp = ((uint32_t)(b0 & 0x1F) << 6) | (uint32_t)(p[i + 1] & 0x3F);
                buf[out++] = (jchar)cp;
                i += 2;
            } else {
                buf[out++] = (jchar)0xFFFD;
                i += 1;
            }
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            if (i + 1 < utf8_len) {
                unsigned char b1 = p[i + 1];
                bool b1_ok = (b0 == 0xE0)   ? (b1 >= 0xA0 && b1 <= 0xBF)
                             : (b0 == 0xED) ? (b1 >= 0x80 && b1 <= 0x9F)
                                            : ((b1 & 0xC0) == 0x80);
                if (b1_ok) {
                    if (i + 2 < utf8_len && (p[i + 2] & 0xC0) == 0x80) {
                        uint32_t cp = ((uint32_t)(b0 & 0x0F) << 12) |
                                      ((uint32_t)(b1 & 0x3F) << 6) |
                                      (uint32_t)(p[i + 2] & 0x3F);
                        buf[out++] = (jchar)cp;
                        i += 3;
                    } else {
                        buf[out++] = (jchar)0xFFFD;
                        i += 2;
                    }
                } else {
                    buf[out++] = (jchar)0xFFFD;
                    i += 1;
                }
            } else {
                buf[out++] = (jchar)0xFFFD;
                i += 1;
            }
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            if (i + 1 < utf8_len) {
                unsigned char b1 = p[i + 1];
                bool b1_ok = (b0 == 0xF0)   ? (b1 >= 0x90 && b1 <= 0xBF)
                             : (b0 == 0xF4) ? (b1 >= 0x80 && b1 <= 0x8F)
                                            : ((b1 & 0xC0) == 0x80);
                if (b1_ok) {
                    if (i + 2 < utf8_len && (p[i + 2] & 0xC0) == 0x80) {
                        if (i + 3 < utf8_len && (p[i + 3] & 0xC0) == 0x80) {
                            uint32_t cp = ((uint32_t)(b0 & 0x07) << 18) |
                                          ((uint32_t)(b1 & 0x3F) << 12) |
                                          ((uint32_t)(p[i + 2] & 0x3F) << 6) |
                                          (uint32_t)(p[i + 3] & 0x3F);
                            cp -= 0x10000;
                            buf[out++] = (jchar)(0xD800 | (cp >> 10));
                            buf[out++] = (jchar)(0xDC00 | (cp & 0x3FF));
                            i += 4;
                        } else {
                            buf[out++] = (jchar)0xFFFD;
                            i += 3;
                        }
                    } else {
                        buf[out++] = (jchar)0xFFFD;
                        i += 2;
                    }
                } else {
                    buf[out++] = (jchar)0xFFFD;
                    i += 1;
                }
            } else {
                buf[out++] = (jchar)0xFFFD;
                i += 1;
            }
        } else {
            buf[out++] = (jchar)0xFFFD;
            i += 1;
        }
    }

    jstring res = (*env)->NewString(env, buf, (jsize)out);
    if (buf != stack_buf) {
        free(buf);
    }
    return res;
}

static void throw_sail_exception(JNIEnv *env, int32_t code, const char *msg) {
    if ((*env)->ExceptionCheck(env)) {
        return;
    }
    jstring message = utf8_to_jstring(env, msg ? msg : "");
    if (!message) {
        return;
    }
    jobject exception = (*env)->NewObject(env, exception_class, exception_init, (jint)code, message);
    (*env)->DeleteLocalRef(env, message);
    if (!exception || (*env)->ExceptionCheck(env)) {
        if (exception) (*env)->DeleteLocalRef(env, exception);
        return;
    }
    (*env)->Throw(env, (jthrowable)exception);
    (*env)->DeleteLocalRef(env, exception);
}

/* Throws what a call failed with, freeing its message; whether it did. */
static int failed(JNIEnv *env, int32_t code, char *err) {
    if (code == SAIL_OK) {
        sail_free_string(err);
        return 0;
    }
    throw_sail_exception(env, code, err ? err : "");
    sail_free_string(err);
    return 1;
}

/* Converts a JVM jstring (UTF-16) into a heap-allocated standard UTF-8 buffer.
 * Lone surrogates are replaced with U+FFFD. When `reject_nul` is true, an
 * embedded U+0000 throws SailException(SAIL_ERR_INVALID_ARGUMENT, ...) and
 * returns false instead of silently truncating. */
static bool jstring_to_utf8_bytes(JNIEnv *env, jstring s, char **out_buf, size_t *out_len, bool reject_nul) {
    *out_buf = NULL;
    if (out_len) {
        *out_len = 0;
    }
    if (!s) {
        return true;
    }
    jsize u16_len = (*env)->GetStringLength(env, s);
    if (u16_len < 0 || (size_t)u16_len > (SIZE_MAX - 1) / 3) {
        throw_oom(env);
        return false;
    }
    char *buf = (char *)malloc((size_t)u16_len * 3 + 1);
    if (!buf) {
        throw_oom(env);
        return false;
    }
    if (u16_len == 0) {
        buf[0] = '\0';
        *out_buf = buf;
        return true;
    }
    const jchar *chars = (*env)->GetStringChars(env, s, NULL);
    if (!chars) {
        free(buf);
        if (!(*env)->ExceptionCheck(env)) {
            throw_oom(env);
        }
        return false;
    }

    size_t pos = 0;
    jsize i = 0;
    while (i < u16_len) {
        uint32_t c = chars[i];
        if (reject_nul && c == 0) {
            (*env)->ReleaseStringChars(env, s, chars);
            free(buf);
            throw_sail_exception(env, SAIL_ERR_INVALID_ARGUMENT, "string contains NUL byte");
            return false;
        }
        if (c < 0x80) {
            buf[pos++] = (char)c;
            i += 1;
        } else if (c < 0x800) {
            buf[pos++] = (char)(0xC0 | (c >> 6));
            buf[pos++] = (char)(0x80 | (c & 0x3F));
            i += 1;
        } else if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 < u16_len && chars[i + 1] >= 0xDC00 && chars[i + 1] <= 0xDFFF) {
                uint32_t low = chars[i + 1];
                uint32_t cp = 0x10000 + (((c - 0xD800) << 10) | (low - 0xDC00));
                buf[pos++] = (char)(0xF0 | (cp >> 18));
                buf[pos++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                buf[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                buf[pos++] = (char)(0x80 | (cp & 0x3F));
                i += 2;
            } else {
                buf[pos++] = (char)0xEF;
                buf[pos++] = (char)0xBF;
                buf[pos++] = (char)0xBD;
                i += 1;
            }
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            buf[pos++] = (char)0xEF;
            buf[pos++] = (char)0xBF;
            buf[pos++] = (char)0xBD;
            i += 1;
        } else {
            buf[pos++] = (char)(0xE0 | (c >> 12));
            buf[pos++] = (char)(0x80 | ((c >> 6) & 0x3F));
            buf[pos++] = (char)(0x80 | (c & 0x3F));
            i += 1;
        }
    }
    buf[pos] = '\0';
    (*env)->ReleaseStringChars(env, s, chars);
    *out_buf = buf;
    if (out_len) {
        *out_len = pos;
    }
    return true;
}

static bool jstring_to_cstr(JNIEnv *env, jstring s, char **out) {
    return jstring_to_utf8_bytes(env, s, out, NULL, true);
}

/* sail's string as Java, freeing it. */
static jstring take(JNIEnv *env, char *out) {
    jstring s = utf8_to_jstring(env, out ? out : "");
    sail_free_string(out);
    return s;
}

/* Platform callbacks: the context is a global reference to the bridge. */

static void platform_release(void *context) {
    JNIEnv *env = env_here();
    if (env) (*env)->DeleteGlobalRef(env, (jobject)context);
}

static bool platform_protect(int32_t fd, void *context) {
    JNIEnv *env = env_here();
    if (!env) return false;
    jboolean ok = (*env)->CallBooleanMethod(env, (jobject)context, protect_socket, (jint)fd);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return false;
    }
    return ok;
}

static int32_t platform_open_tun(const char *request, void *context) {
    JNIEnv *env = env_here();
    if (!env) return -1;
    jstring json = utf8_to_jstring(env, request);
    if (!json) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return -1;
    }
    jint fd = (*env)->CallIntMethod(env, (jobject)context, open_tun, json);
    (*env)->DeleteLocalRef(env, json);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return -1;
    }
    return fd;
}

static int32_t platform_service(void *context, jmethodID method) {
    JNIEnv *env = env_here();
    if (!env) return SAIL_ERR_INTERNAL;
    jint code = (*env)->CallIntMethod(env, (jobject)context, method);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return SAIL_ERR_INTERNAL;
    }
    return code;
}

/* Who opened a connection: the bridge's JSON, into sail's buffer; minus
 * what it needs when the buffer is too small, 0 when it cannot tell. */
static ptrdiff_t platform_find_owner(const char *query, char *out, size_t out_len, void *context) {
    JNIEnv *env = env_here();
    if (!env) return 0;
    jstring q = utf8_to_jstring(env, query);
    if (!q) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return 0;
    }
    jstring reply = (jstring)(*env)->CallObjectMethod(env, (jobject)context, find_owner, q);
    (*env)->DeleteLocalRef(env, q);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        if (reply) (*env)->DeleteLocalRef(env, reply);
        return 0;
    }
    if (!reply) return 0;
    char *json = NULL;
    size_t len = 0;
    if (!jstring_to_utf8_bytes(env, reply, &json, &len, false)) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        (*env)->DeleteLocalRef(env, reply);
        return 0;
    }
    ptrdiff_t written;
    if (len > out_len) {
        written = -(ptrdiff_t)len;
    } else {
        if (len > 0) {
            memcpy(out, json, len);
        }
        written = (ptrdiff_t)len;
    }
    free(json);
    (*env)->DeleteLocalRef(env, reply);
    return written;
}

static int32_t platform_stop(void *context) { return platform_service(context, service_stop); }
static int32_t platform_reload(void *context) { return platform_service(context, service_reload); }

/* Event callbacks: the context is a global reference to the sink. */

static void event(uint32_t kind, const char *json, void *context) {
    JNIEnv *env = env_here();
    if (!env) return;
    jstring s = utf8_to_jstring(env, json);
    if (!s) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return;
    }
    (*env)->CallVoidMethod(env, (jobject)context, on_event, (jint)kind, s);
    (*env)->DeleteLocalRef(env, s);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
}

static void event_release(void *context) {
    JNIEnv *env = env_here();
    if (!env) return;
    (*env)->CallVoidMethod(env, (jobject)context, on_release);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    (*env)->DeleteGlobalRef(env, (jobject)context);
}

#define NATIVE(name) Java_io_github_peakpassvpn_sail_Native_##name

JNIEXPORT jlong JNICALL NATIVE(instanceNew)(JNIEnv *env, jclass cls, jstring settings, jobject bridge,
                                            jboolean protect, jboolean tun, jboolean stop, jboolean reload,
                                            jboolean owner) {
    (void)cls;
    char *s = NULL;
    if (!jstring_to_cstr(env, settings, &s)) {
        return 0;
    }
    SailPlatform platform;
    memset(&platform, 0, sizeof platform);
    platform.struct_size = sizeof platform;
    if (bridge) {
        platform.context = (*env)->NewGlobalRef(env, bridge);
        if (!platform.context) {
            free(s);
            if (!(*env)->ExceptionCheck(env)) throw_oom(env);
            return 0;
        }
        platform.release = platform_release;
        if (protect) platform.protect_socket = platform_protect;
        if (tun) platform.open_tun = platform_open_tun;
        if (stop) platform.service_stop = platform_stop;
        if (reload) platform.service_reload = platform_reload;
        if (owner) platform.find_connection_owner = platform_find_owner;
    }
    SailInstance instance = 0;
    char *err = NULL;
    int32_t code = sail_instance_new(s, &platform, &instance, &err);
    free(s);
    if (code != SAIL_OK && platform.context) {
        /* A call that fails takes nothing of the context. */
        (*env)->DeleteGlobalRef(env, (jobject)platform.context);
    }
    failed(env, code, err);
    return (jlong)instance;
}

JNIEXPORT jlong JNICALL NATIVE(clientConnect)(JNIEnv *env, jclass cls, jstring options) {
    (void)cls;
    char *o = NULL;
    if (!jstring_to_cstr(env, options, &o)) {
        return 0;
    }
    SailInstance client = 0;
    char *err = NULL;
    int32_t code = sail_client_connect(o, &client, &err);
    free(o);
    failed(env, code, err);
    return (jlong)client;
}

JNIEXPORT void JNICALL NATIVE(instanceFree)(JNIEnv *env, jclass cls, jlong instance) {
    (void)env;
    (void)cls;
    sail_instance_free((SailInstance)instance);
}

/* A call taking one optional string and nothing else back. */
#define STRING_CALL(name, function)                                                       \
    JNIEXPORT void JNICALL NATIVE(name)(JNIEnv *env, jclass cls, jlong h, jstring arg) {  \
        (void)cls;                                                                        \
        char *a = NULL;                                                                   \
        if (!jstring_to_cstr(env, arg, &a)) return;                                       \
        char *err = NULL;                                                                 \
        int32_t code = function((SailInstance)h, a, &err);                                \
        free(a);                                                                          \
        failed(env, code, err);                                                           \
    }

STRING_CALL(instanceStart, sail_instance_start)
STRING_CALL(instanceStartFile, sail_instance_start_file)
STRING_CALL(instanceReload, sail_instance_reload)
STRING_CALL(instanceServe, sail_instance_serve)
STRING_CALL(setMode, sail_set_mode)
STRING_CALL(setNetworkState, sail_set_network_state)
STRING_CALL(updateProvider, sail_update_provider)
STRING_CALL(updateRuleSet, sail_update_rule_set)
STRING_CALL(addInbound, sail_add_inbound)

JNIEXPORT jlong JNICALL NATIVE(removeInbound)(JNIEnv *env, jclass cls, jlong h, jstring tag) {
    (void)cls;
    char *t = NULL;
    if (!jstring_to_cstr(env, tag, &t)) {
        return 0;
    }
    uint64_t closed = 0;
    char *err = NULL;
    int32_t code = sail_remove_inbound((SailInstance)h, t, &closed, &err);
    free(t);
    failed(env, code, err);
    return (jlong)closed;
}

/* A reload, with its options, answering what it did as JSON. */
JNIEXPORT jstring JNICALL NATIVE(instanceReloadWith)(JNIEnv *env, jclass cls, jlong h, jstring config,
                                                     jstring options) {
    (void)cls;
    char *c = NULL;
    char *o = NULL;
    jstring result = NULL;
    if (!jstring_to_cstr(env, config, &c) || !jstring_to_cstr(env, options, &o)) {
        goto cleanup;
    }
    char *out = NULL;
    char *err = NULL;
    int32_t code = sail_instance_reload_with((SailInstance)h, c, o, &out, &err);
    if (!failed(env, code, err)) {
        result = take(env, out);
    } else {
        sail_free_string(out);
    }
cleanup:
    free(c);
    free(o);
    return result;
}

/* A call answering JSON. */
#define JSON_CALL(name, function)                                             \
    JNIEXPORT jstring JNICALL NATIVE(name)(JNIEnv *env, jclass cls, jlong h) { \
        (void)cls;                                                            \
        char *out = NULL;                                                     \
        char *err = NULL;                                                     \
        if (failed(env, function((SailInstance)h, &out, &err), err)) {        \
            sail_free_string(out);                                            \
            return NULL;                                                      \
        }                                                                     \
        return take(env, out);                                                \
    }

JSON_CALL(instanceState, sail_instance_state)
JSON_CALL(instanceStopReport, sail_instance_stop_report)
JSON_CALL(instanceCapabilities, sail_instance_capabilities)
JSON_CALL(traffic, sail_traffic)
JSON_CALL(connections, sail_connections)
JSON_CALL(outbounds, sail_outbounds)
JSON_CALL(groups, sail_groups)
JSON_CALL(mode, sail_mode)
JSON_CALL(providers, sail_providers)
JSON_CALL(ruleSets, sail_rule_sets)

JNIEXPORT jstring JNICALL NATIVE(capabilities)(JNIEnv *env, jclass cls) {
    (void)cls;
    char *out = NULL;
    char *err = NULL;
    if (failed(env, sail_capabilities(&out, &err), err)) {
        sail_free_string(out);
        return NULL;
    }
    return take(env, out);
}

JNIEXPORT void JNICALL NATIVE(instanceStop)(JNIEnv *env, jclass cls, jlong h, jint timeout_ms) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_instance_stop((SailInstance)h, (uint32_t)timeout_ms, &err), err);
}

JNIEXPORT jboolean JNICALL NATIVE(closeConnection)(JNIEnv *env, jclass cls, jlong h, jlong id) {
    (void)cls;
    bool closed = false;
    char *err = NULL;
    failed(env, sail_close_connection((SailInstance)h, (uint64_t)id, &closed, &err), err);
    return closed;
}

JNIEXPORT jlong JNICALL NATIVE(closeAllConnections)(JNIEnv *env, jclass cls, jlong h) {
    (void)cls;
    uint64_t count = 0;
    char *err = NULL;
    failed(env, sail_close_all_connections((SailInstance)h, &count, &err), err);
    return (jlong)count;
}

JNIEXPORT jint JNICALL NATIVE(dial)(JNIEnv *env, jclass cls, jlong h, jstring outbound, jstring network,
                                    jstring host, jint port, jint timeout_ms) {
    (void)cls;
    char *o = NULL;
    char *n = NULL;
    char *a = NULL;
    int32_t fd = -1;
    if (!jstring_to_cstr(env, outbound, &o) ||
        !jstring_to_cstr(env, network, &n) ||
        !jstring_to_cstr(env, host, &a)) {
        goto cleanup;
    }
    char *err = NULL;
    int32_t code = sail_dial((SailInstance)h, o, n, a, (uint16_t)port, (uint32_t)timeout_ms, &fd, &err);
    failed(env, code, err);
cleanup:
    free(o);
    free(n);
    free(a);
    return fd;
}

JNIEXPORT void JNICALL NATIVE(select)(JNIEnv *env, jclass cls, jlong h, jstring group, jstring member) {
    (void)cls;
    char *g = NULL;
    char *m = NULL;
    if (!jstring_to_cstr(env, group, &g) || !jstring_to_cstr(env, member, &m)) {
        goto cleanup;
    }
    char *err = NULL;
    int32_t code = sail_select((SailInstance)h, g, m, &err);
    failed(env, code, err);
cleanup:
    free(g);
    free(m);
}

JNIEXPORT jlong JNICALL NATIVE(delay)(JNIEnv *env, jclass cls, jlong h, jstring tag, jstring url, jint timeout_ms) {
    (void)cls;
    char *t = NULL;
    char *u = NULL;
    uint64_t delay = 0;
    if (!jstring_to_cstr(env, tag, &t) || !jstring_to_cstr(env, url, &u)) {
        goto cleanup;
    }
    char *err = NULL;
    int32_t code = sail_delay((SailInstance)h, t, u, (uint32_t)timeout_ms, &delay, &err);
    failed(env, code, err);
cleanup:
    free(t);
    free(u);
    return (jlong)delay;
}

JNIEXPORT jlong JNICALL NATIVE(urlTest)(JNIEnv *env, jclass cls, jlong h, jstring tag, jstring url, jint timeout_ms) {
    (void)cls;
    char *t = NULL;
    char *u = NULL;
    uint64_t operation = 0;
    if (!jstring_to_cstr(env, tag, &t) || !jstring_to_cstr(env, url, &u)) {
        goto cleanup;
    }
    char *err = NULL;
    int32_t code = sail_url_test((SailInstance)h, t, u, (uint32_t)timeout_ms, &operation, &err);
    failed(env, code, err);
cleanup:
    free(t);
    free(u);
    return (jlong)operation;
}

JNIEXPORT void JNICALL NATIVE(cancel)(JNIEnv *env, jclass cls, jlong operation) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_cancel((SailOperation)operation, &err), err);
}

JNIEXPORT void JNICALL NATIVE(networkChanged)(JNIEnv *env, jclass cls, jlong h, jint mtu) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_network_changed((SailInstance)h, (uint16_t)mtu, &err), err);
}

JNIEXPORT void JNICALL NATIVE(sleep)(JNIEnv *env, jclass cls, jlong h) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_sleep((SailInstance)h, &err), err);
}

JNIEXPORT void JNICALL NATIVE(wake)(JNIEnv *env, jclass cls, jlong h) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_wake((SailInstance)h, &err), err);
}

JNIEXPORT void JNICALL NATIVE(clearLogs)(JNIEnv *env, jclass cls, jlong h) {
    (void)cls;
    char *err = NULL;
    failed(env, sail_clear_logs((SailInstance)h, &err), err);
}

JNIEXPORT jlong JNICALL NATIVE(subscribe)(JNIEnv *env, jclass cls, jlong h, jint kind, jstring options, jobject sink) {
    (void)cls;
    if (!sink) {
        throw_sail_exception(env, SAIL_ERR_INVALID_ARGUMENT, "the sink is null");
        return 0;
    }
    char *o = NULL;
    if (!jstring_to_cstr(env, options, &o)) {
        return 0;
    }
    jobject context = (*env)->NewGlobalRef(env, sink);
    if (!context) {
        free(o);
        if (!(*env)->ExceptionCheck(env)) throw_oom(env);
        return 0;
    }
    SailSubscription subscription = 0;
    char *err = NULL;
    int32_t code = sail_subscribe((SailInstance)h, (uint32_t)kind, o, event, context, event_release, &subscription, &err);
    free(o);
    if (code != SAIL_OK) {
        /* A call that fails takes nothing of the context. */
        (*env)->DeleteGlobalRef(env, context);
    }
    failed(env, code, err);
    return (jlong)subscription;
}

JNIEXPORT void JNICALL NATIVE(unsubscribe)(JNIEnv *env, jclass cls, jlong subscription) {
    (void)env;
    (void)cls;
    /* Ended already is no harm. */
    sail_unsubscribe((SailSubscription)subscription, NULL);
}
