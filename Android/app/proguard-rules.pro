# ProGuard / R8 rules for PhoneKey
# Keep public biometric callback and security contracts intact for Phase 02 extensibility.

-keep class com.nuranova.phonekey.auth.** { *; }
-keep class com.nuranova.phonekey.security.** { *; }
