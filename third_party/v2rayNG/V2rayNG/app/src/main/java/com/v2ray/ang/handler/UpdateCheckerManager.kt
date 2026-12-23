package com.v2ray.ang.handler

import android.os.Build
import com.v2ray.ang.AppConfig
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.dto.CheckUpdateResult
import com.v2ray.ang.dto.GitHubRelease
import com.v2ray.ang.dto.UrlContentRequest
import com.v2ray.ang.extension.concatUrl
import com.v2ray.ang.util.HttpUtil
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.util.LogUtil
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

object UpdateCheckerManager {
    private const val GITHUB_API_HEADERS =
        """{"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"}"""
    private const val API_TIMEOUT_MS = 10_000

    suspend fun checkForUpdate(includePreRelease: Boolean = false): CheckUpdateResult = withContext(Dispatchers.IO) {
        val proxyUsername = SettingsManager.getSocksUsername()
        val proxyPassword = SettingsManager.getSocksPassword()
        val httpPort = SettingsManager.getHttpPort()

        val listUrl = "${AppConfig.APP_API_URL}?per_page=10"
        val listResponse = fetchWithProxyFallback(listUrl, httpPort, proxyUsername, proxyPassword)
        var releases = listResponse
            ?.let { JsonUtil.fromJsonSafe(it, Array<GitHubRelease>::class.java)?.toList() }
            .orEmpty()

        if (releases.isEmpty() && !includePreRelease) {
            val latestUrl = AppConfig.APP_API_URL.concatUrl("latest")
            val latestResponse = fetchWithProxyFallback(latestUrl, httpPort, proxyUsername, proxyPassword)
                ?: throw IllegalStateException("Failed to get response")
            val latest = JsonUtil.fromJsonSafe(latestResponse, GitHubRelease::class.java)
            if (latest != null) {
                releases = listOf(latest)
            }
        } else if (listResponse == null) {
            throw IllegalStateException("Failed to get response")
        }

        val isFdroid = BuildConfig.APPLICATION_ID.contains("fdroid", ignoreCase = true)
        val abi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()
        val result = resolveUpdateResult(
            releases = releases,
            currentVersion = BuildConfig.VERSION_NAME,
            abi = abi,
            isFdroid = isFdroid,
            includePreRelease = includePreRelease
        )

        if (result.hasUpdate) {
            LogUtil.i(
                AppConfig.TAG,
                "Found new version: ${result.latestVersion} (current: ${BuildConfig.VERSION_NAME})"
            )
        }
        return@withContext result
    }

    private fun fetchWithProxyFallback(
        url: String,
        httpPort: Int,
        proxyUsername: String?,
        proxyPassword: String?
    ): String? {
        val userAgent = "xray-qfast/${BuildConfig.VERSION_NAME}"
        val direct = runCatching {
            HttpUtil.getUrlContentWithUserAgent(
                UrlContentRequest(
                    url = url,
                    timeout = API_TIMEOUT_MS,
                    userAgent = userAgent,
                    requestHeaders = GITHUB_API_HEADERS
                )
            )
        }.getOrNull()
        if (!direct.isNullOrBlank()) {
            return direct
        }

        if (httpPort != 0) {
            val proxied = runCatching {
                HttpUtil.getUrlContentWithUserAgent(
                    UrlContentRequest(
                        url = url,
                        timeout = API_TIMEOUT_MS,
                        httpPort = httpPort,
                        proxyUsername = proxyUsername,
                        proxyPassword = proxyPassword,
                        userAgent = userAgent,
                        requestHeaders = GITHUB_API_HEADERS
                    )
                )
            }.getOrNull()
            if (!proxied.isNullOrBlank()) {
                return proxied
            }
        }
        return null
    }

    internal fun resolveUpdateResult(
        releases: List<GitHubRelease>,
        currentVersion: String,
        abi: String,
        isFdroid: Boolean,
        includePreRelease: Boolean
    ): CheckUpdateResult {
        var bestRelease: GitHubRelease? = null
        var bestAsset: GitHubRelease.Asset? = null
        var bestVersion: String? = null

        for (release in releases) {
            if (release.draft || release.tagName.isBlank()) {
                continue
            }
            if (!includePreRelease && release.prerelease) {
                continue
            }
            val asset = selectApkAsset(release, abi, isFdroid) ?: continue
            val candidateVersion = release.tagName.trim().removePrefix("v")
            if (bestVersion == null || compareVersions(candidateVersion, bestVersion) > 0) {
                bestVersion = candidateVersion
                bestRelease = release
                bestAsset = asset
            }
        }

        if (bestRelease == null || bestAsset == null || bestVersion == null) {
            return CheckUpdateResult(hasUpdate = false)
        }

        // If the published APK itself is a debug-signed fallback build and the installed
        // app is also a debug build, strip "-debug" before comparing so v1.0.0-debug does
        // not infinitely prompt to update to the same v1.0.0 debug APK.
        val effectiveCurrent = if (
            bestAsset.name.contains("-debug-", ignoreCase = true) &&
            currentVersion.endsWith("-debug", ignoreCase = true)
        ) {
            currentVersion.dropLast("-debug".length)
        } else {
            currentVersion
        }

        return if (compareVersions(bestVersion, effectiveCurrent) > 0) {
            CheckUpdateResult(
                hasUpdate = true,
                latestVersion = bestVersion,
                releaseNotes = bestRelease.body.orEmpty(),
                downloadUrl = bestAsset.browserDownloadUrl,
                isPreRelease = bestRelease.prerelease
            )
        } else {
            CheckUpdateResult(hasUpdate = false)
        }
    }

    internal fun compareVersions(version1: String, version2: String): Int {
        val v1 = version1.substringBefore('-').split(".")
        val v2 = version2.substringBefore('-').split(".")

        for (i in 0 until maxOf(v1.size, v2.size)) {
            val num1 = if (i < v1.size) v1[i].toIntOrNull() ?: 0 else 0
            val num2 = if (i < v2.size) v2[i].toIntOrNull() ?: 0 else 0
            if (num1 != num2) return num1 - num2
        }
        val v1Pre = version1.contains('-')
        val v2Pre = version2.contains('-')
        return when {
            !v1Pre && v2Pre -> 1
            v1Pre && !v2Pre -> -1
            else -> 0
        }
    }

    internal fun selectApkAsset(
        release: GitHubRelease,
        abi: String,
        isFdroid: Boolean
    ): GitHubRelease.Asset? {
        val fDroid = "fdroid"
        val apkAssets = release.assets.filter {
            it.name.endsWith(".apk", ignoreCase = true) && it.browserDownloadUrl.isNotBlank()
        }
        if (apkAssets.isEmpty()) {
            return null
        }

        val flavorAssets = apkAssets.filter {
            if (isFdroid) {
                it.name.contains(fDroid, ignoreCase = true)
            } else {
                !it.name.contains(fDroid, ignoreCase = true)
            }
        }

        val matchAbi = { asset: GitHubRelease.Asset ->
            abi.isNotBlank() && asset.name.contains("_$abi.apk", ignoreCase = true)
        }
        val matchUniversal = { asset: GitHubRelease.Asset ->
            asset.name.contains("universal", ignoreCase = true)
        }

        return flavorAssets.firstOrNull(matchAbi)
            ?: flavorAssets.firstOrNull { abi.isNotBlank() && it.name.contains(abi, ignoreCase = true) }
            ?: flavorAssets.firstOrNull(matchUniversal)
            ?: apkAssets.firstOrNull(matchAbi)
            ?: apkAssets.firstOrNull { abi.isNotBlank() && it.name.contains(abi, ignoreCase = true) }
            ?: apkAssets.firstOrNull(matchUniversal)
    }
}
