# JNA finds the UniFFI bindings (uniffi.navia_core, uniffi.navia_tor) by reflection and name.
-keep class uniffi.** { *; }

# JNA's own AAR ships no rules.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-dontwarn java.awt.*
