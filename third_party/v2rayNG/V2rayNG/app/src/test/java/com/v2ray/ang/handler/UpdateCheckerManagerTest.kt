package com.v2ray.ang.handler

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.GitHubRelease
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class UpdateCheckerManagerTest {

    @Test
    fun appApiUrlPointsToXrayQfastPublicGitHubReleases() {
        assertEquals("https://github.com/dwn64/xray-qfast", AppConfig.APP_URL)
        assertEquals("https://api.github.com/repos/dwn64/xray-qfast/releases", AppConfig.APP_API_URL)
    }

    @Test
    fun selectsNewestCompatibleReleaseSkippingDraftsAndNonApkReleases() {
        val releases = listOf(
            GitHubRelease(
                tagName = "v1.3.0",
                draft = true,
                assets = listOf(
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.3.0-fdroid_arm64-v8a.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.3.0/xray-qfast_1.3.0-fdroid_arm64-v8a.apk"
                    )
                )
            ),
            GitHubRelease(
                tagName = "v1.2.1",
                assets = listOf(
                    GitHubRelease.Asset(
                        name = "xray-qfast-linux-amd64",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.2.1/xray-qfast-linux-amd64"
                    )
                )
            ),
            GitHubRelease(
                tagName = "v1.2.0",
                body = "QFast release notes",
                assets = listOf(
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.2.0-fdroid_x86.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_x86.apk"
                    ),
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.2.0-fdroid_x86_64.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_x86_64.apk"
                    ),
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.2.0-fdroid_arm64-v8a.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_arm64-v8a.apk"
                    ),
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.2.0-fdroid_universal.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_universal.apk"
                    )
                )
            )
        )

        val armResult = UpdateCheckerManager.resolveUpdateResult(
            releases = releases,
            currentVersion = "1.0.0",
            abi = "arm64-v8a",
            isFdroid = true,
            includePreRelease = false
        )
        assertTrue(armResult.hasUpdate)
        assertEquals("1.2.0", armResult.latestVersion)
        assertEquals("QFast release notes", armResult.releaseNotes)
        assertEquals(
            "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_arm64-v8a.apk",
            armResult.downloadUrl
        )

        // Exact ABI matching prevents "x86" from accidentally matching "x86_64".
        val x86Result = UpdateCheckerManager.resolveUpdateResult(
            releases = releases,
            currentVersion = "1.0.0",
            abi = "x86",
            isFdroid = true,
            includePreRelease = false
        )
        assertEquals(
            "https://github.com/dwn64/xray-qfast/releases/download/v1.2.0/xray-qfast_1.2.0-fdroid_x86.apk",
            x86Result.downloadUrl
        )
    }

    @Test
    fun debugFallbackDoesNotSelfLoopOnSameTagButDetectsNewerTagAndReleaseUpgrade() {
        val debugReleaseV1 = listOf(
            GitHubRelease(
                tagName = "v1.0.0",
                body = null,
                assets = listOf(
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.0.0-debug-fdroid_arm64-v8a.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.0.0/xray-qfast_1.0.0-debug-fdroid_arm64-v8a.apk"
                    )
                )
            )
        )
        val sameDebug = UpdateCheckerManager.resolveUpdateResult(
            releases = debugReleaseV1,
            currentVersion = "1.0.0-debug",
            abi = "arm64-v8a",
            isFdroid = true,
            includePreRelease = false
        )
        assertFalse(sameDebug.hasUpdate)

        val newerDebug = UpdateCheckerManager.resolveUpdateResult(
            releases = listOf(
                GitHubRelease(
                    tagName = "v1.0.1",
                    assets = listOf(
                        GitHubRelease.Asset(
                            name = "xray-qfast_1.0.1-debug-fdroid_arm64-v8a.apk",
                            browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.0.1/xray-qfast_1.0.1-debug-fdroid_arm64-v8a.apk"
                        )
                    )
                )
            ),
            currentVersion = "1.0.0-debug",
            abi = "arm64-v8a",
            isFdroid = true,
            includePreRelease = false
        )
        assertTrue(newerDebug.hasUpdate)
        assertEquals("1.0.1", newerDebug.latestVersion)

        val signedReleaseV1 = listOf(
            GitHubRelease(
                tagName = "v1.0.0",
                assets = listOf(
                    GitHubRelease.Asset(
                        name = "xray-qfast_1.0.0-fdroid_arm64-v8a.apk",
                        browserDownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.0.0/xray-qfast_1.0.0-fdroid_arm64-v8a.apk"
                    )
                )
            )
        )
        val upgradeToSigned = UpdateCheckerManager.resolveUpdateResult(
            releases = signedReleaseV1,
            currentVersion = "1.0.0-debug",
            abi = "arm64-v8a",
            isFdroid = true,
            includePreRelease = false
        )
        assertTrue(upgradeToSigned.hasUpdate)
    }
}
