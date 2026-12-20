plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing is read from the environment so no key ever lives in the repository.
//   AEROLITH_KEYSTORE, AEROLITH_KEYSTORE_PASSWORD, AEROLITH_KEY_ALIAS
val keystorePath: String? = System.getenv("AEROLITH_KEYSTORE")

android {
    namespace = "dev.aerolith.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.aerolith.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    signingConfigs {
        if (keystorePath != null) {
            create("release") {
                storeFile = file(keystorePath)
                storePassword = System.getenv("AEROLITH_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("AEROLITH_KEY_ALIAS") ?: "aerolith"
                keyPassword = System.getenv("AEROLITH_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (keystorePath != null) signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    lint { abortOnError = false }
}
