import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
}

val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        keystorePropsFile.inputStream().use { stream -> load(stream) }
    }
}

// 更新链常量：公钥非秘密，可直接嵌入；证书 pin 由 CI/owner 通过 Gradle property 注入，
// 缺省为空（release 下载安装会 fail-closed 为 pin_missing）。
// W4 CI 接线：版本与公钥可由 -P 注入（mclashVersionCode/mclashVersionName/
// mclashUpdatePublicKeyHex），缺省保持本地构建原值不变。
val fallbackVersionCode = 2
val fallbackVersionName = "0.0.2-beta"
val fallbackUpdatePublicKeyHex = "de8f9f3f26aec4a3e06b549d0be8b137bf28f351a61e7ff10c1a1333f2ddf733"

fun nonEmptyProperty(name: String): String? =
    providers.gradleProperty(name).orNull?.trim()?.takeIf { it.isNotEmpty() }

val appVersionCode = nonEmptyProperty("mclashVersionCode")?.let { raw ->
    require(raw.matches(Regex("^[1-9][0-9]{0,8}$"))) { "mclashVersionCode must be a positive integer" }
    raw.toInt()
} ?: fallbackVersionCode

val appVersionName = nonEmptyProperty("mclashVersionName")?.also { raw ->
    require(raw.matches(Regex("^[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.-]+)?$"))) { "mclashVersionName must be x.y.z or x.y.z-pre" }
} ?: fallbackVersionName

val updatePublicKeyHex = (nonEmptyProperty("mclashUpdatePublicKeyHex")?.also { raw ->
    require(raw.matches(Regex("^[0-9a-fA-F]{64}$"))) { "mclashUpdatePublicKeyHex must be 32-byte hex" }
} ?: fallbackUpdatePublicKeyHex).lowercase()
val updatePinnedCertSha256 = providers.gradleProperty("mclashUpdatePinnedCertSha256")
    .orNull?.trim()?.takeIf { it.matches(Regex("^[0-9a-fA-F]{64}$")) }
    ?: ""

android {
    namespace = "cn.mcloud.mclash"
    compileSdk = libs.versions.compileSdk.get().toInt()
    buildToolsVersion = libs.versions.buildTools.get()

    defaultConfig {
        applicationId = "cn.mcloud.mclash"
        minSdk = libs.versions.minSdk.get().toInt()
        targetSdk = libs.versions.targetSdk.get().toInt()
        versionCode = appVersionCode
        versionName = appVersionName
        buildConfigField("String", "UPDATE_PUBLIC_KEY_HEX", "\"$updatePublicKeyHex\"")
        buildConfigField("String", "PINNED_CERT_SHA256", "\"$updatePinnedCertSha256\"")
    }

    signingConfigs {
        if (keystorePropsFile.exists()) {
            create("release") {
                storeFile = file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (keystorePropsFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        buildConfig = true
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(project(":service"))
    implementation(project(":core-android"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.ktx)
    implementation(libs.androidx.fragment.ktx)
    implementation(libs.material)

    testImplementation("junit:junit:4.13.2")
}
