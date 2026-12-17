# ProGuard / R8 rules for PhoneKey
-keep class com.nuranova.phonekey.auth.** { *; }
-keep class com.nuranova.phonekey.security.** { *; }
-keep class com.nuranova.phonekey.protocol.** { *; }
-keep class com.nuranova.phonekey.model.** { *; }

# OkHttp optional platform integrations
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn javax.annotation.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
