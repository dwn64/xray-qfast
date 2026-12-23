package com.v2ray.ang.ui.mobile.server

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.expandVertically
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.v2ray.ang.R
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.QfastConfig
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.ui.mobile.compose.CollapsiblePreferenceGroupHeader
import com.v2ray.ang.ui.mobile.compose.FormDropdownField
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.ui.mobile.compose.SettingsSwitchItem

class ServerQfastActivity : BaseServerActivity() {

    override val serverConfigType: EConfigType = EConfigType.QFAST

    @Composable
    override fun ScreenContent() {
        val uiState = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.from(initialConfig = initialConfig)
        }.apply {
            configType = EConfigType.QFAST
            network = NetworkType.QFAST.type
            streamSecurity = "none"
        }

        ServerEditorScaffold(
            title = "QFast",
            state = uiState,
            onSaveClick = { saveServer(uiState) }
        ) {
            CommonBasicFields(uiState)
            QfastProtocolFields(uiState)
        }
    }

    private var hasInvalidNumericDraft: Boolean = false

    override fun validateProtocolConfig(config: ProfileItem): Boolean {
        val port = config.serverPort?.toIntOrNull() ?: 0
        if (port !in 1..65535 || config.password.isNullOrEmpty()) {
            return false
        }
        if (hasInvalidNumericDraft) {
            toast(R.string.qfast_err_invalid_fields)
            return false
        }
        config.network = NetworkType.QFAST.type
        config.security = "none"
        config.qfast = (config.qfast ?: QfastConfig.default()).normalized()
        return true
    }

    private fun intOrBlank(value: Int): String = if (value == 0) "" else value.toString()

    @Composable
    private fun QfastProtocolFields(state: ServerUiState) {
        val qf = state.qfast
        val stateKey = editGuid.ifEmpty { initialConfig.hashCode().toString() }

        var upText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.upMbps)) }
        var downText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.downMbps)) }
        var maxOhText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.fecMaxOverhead)) }
        var dataShardsText by rememberSaveable(stateKey) { mutableStateOf(qf.fecDataShards.toString()) }
        var parityShardsText by rememberSaveable(stateKey) { mutableStateOf(qf.fecParityShards.toString()) }
        var flushMsText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.fecFlushMs)) }
        var smallThreshText by rememberSaveable(stateKey) { mutableStateOf(qf.fecSmallThreshold.toString()) }
        var mtuText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.mtu)) }
        var keepAliveText by rememberSaveable(stateKey) { mutableStateOf(qf.keepAliveSec.toString()) }
        var idleTimeoutText by rememberSaveable(stateKey) { mutableStateOf(qf.idleTimeoutSec.toString()) }
        var udpIdleText by rememberSaveable(stateKey) { mutableStateOf(qf.udpIdleTimeoutSec.toString()) }
        var streamWinText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.streamReceiveWindowMb)) }
        var connWinText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.connReceiveWindowMb)) }
        var replayWinText by rememberSaveable(stateKey) { mutableStateOf(qf.replayWindowSec.toString()) }

        val initialHasCustomTransport = qf.mtu != QfastConfig.DEFAULT_MTU ||
            qf.keepAliveSec != QfastConfig.DEFAULT_KEEP_ALIVE_SEC ||
            qf.idleTimeoutSec != QfastConfig.DEFAULT_IDLE_TIMEOUT_SEC ||
            qf.udpIdleTimeoutSec != QfastConfig.DEFAULT_UDP_IDLE_TIMEOUT_SEC ||
            qf.streamReceiveWindowMb != QfastConfig.DEFAULT_STREAM_WINDOW_MB ||
            qf.connReceiveWindowMb != QfastConfig.DEFAULT_CONN_WINDOW_MB ||
            qf.replayWindowSec != QfastConfig.DEFAULT_REPLAY_WINDOW_SEC

        var advancedExpanded by rememberSaveable(stateKey) {
            mutableStateOf(!qf.isPurePriority() || initialHasCustomTransport)
        }

        fun applyConfig(next: QfastConfig, syncBandwidth: Boolean = false) {
            state.qfast = next
            if (syncBandwidth) {
                upText = intOrBlank(next.upMbps)
                downText = intOrBlank(next.downMbps)
            }
            maxOhText = intOrBlank(next.fecMaxOverhead)
            dataShardsText = next.fecDataShards.toString()
            parityShardsText = next.fecParityShards.toString()
            flushMsText = intOrBlank(next.fecFlushMs)
            smallThreshText = next.fecSmallThreshold.toString()
            mtuText = intOrBlank(next.mtu)
            keepAliveText = next.keepAliveSec.toString()
            idleTimeoutText = next.idleTimeoutSec.toString()
            udpIdleText = next.udpIdleTimeoutSec.toString()
            streamWinText = intOrBlank(next.streamReceiveWindowMb)
            connWinText = intOrBlank(next.connReceiveWindowMb)
            replayWinText = next.replayWindowSec.toString()
        }

        val upErr = upText.isNotEmpty() && (upText.toIntOrNull()?.let { it !in 0..100000 } ?: true)
        val downErr = downText.isNotEmpty() && (downText.toIntOrNull()?.let { it !in 0..100000 } ?: true)
        val maxOhErr = qf.fecMode == "auto" && maxOhText.isNotEmpty() &&
            (maxOhText.toIntOrNull()?.let { it !in 0..100 } ?: true)

        val parsedD = dataShardsText.toIntOrNull()
        val parsedP = if (parityShardsText.isEmpty()) 0 else parityShardsText.toIntOrNull()
        val shardSum = if (parsedD != null && parsedP != null) parsedD + parsedP else 0
        val shardSumErr = qf.fecMode == "fixed" && parsedD != null && parsedP != null && shardSum > 48
        val dataShardsErr = qf.fecMode == "fixed" && (parsedD == null || parsedD !in 1..32 || shardSumErr)
        val parityShardsErr = qf.fecMode == "fixed" && (parsedP == null || parsedP !in 0..32 || shardSumErr)

        val flushMsErr = qf.fecMode != "off" && flushMsText.isNotEmpty() &&
            (flushMsText.toIntOrNull()?.let { it != 0 && it !in 1..100 } ?: true)
        val smallThreshErr = qf.fecMode != "off" && smallThreshText.isNotEmpty() &&
            (smallThreshText.toIntOrNull()?.let { it != 0 && it !in 64..600 } ?: true)

        val mtuErr = mtuText.isNotEmpty() &&
            (mtuText.toIntOrNull()?.let { it != 0 && it !in QfastConfig.MIN_MTU..QfastConfig.MAX_MTU } ?: true)
        val keepAliveErr = keepAliveText.isNotEmpty() && (keepAliveText.toIntOrNull()?.let { it < 0 } ?: true)
        val idleErr = idleTimeoutText.isNotEmpty() &&
            (idleTimeoutText.toIntOrNull()?.let { it != 0 && it !in 5..3600 } ?: true)
        val udpIdleErr = udpIdleText.isNotEmpty() &&
            (udpIdleText.toIntOrNull()?.let { it != 0 && it !in 5..3600 } ?: true)

        val parsedSwin = if (streamWinText.isEmpty()) 0 else streamWinText.toIntOrNull()
        val parsedCwin = if (connWinText.isEmpty()) 0 else connWinText.toIntOrNull()
        val swinErr = parsedSwin == null || (parsedSwin != 0 && parsedSwin !in 8..256)
        val effSwin = parsedSwin?.takeIf { it >= 8 } ?: 0
        val cwinErr = parsedCwin == null ||
            (parsedCwin != 0 && (parsedCwin !in 20..512 || (effSwin > 0 && parsedCwin < effSwin)))
        val replayWinErr = replayWinText.isNotEmpty() && (replayWinText.toIntOrNull()?.let { it < 0 } ?: true)

        val hasAnyError = upErr || downErr || maxOhErr || dataShardsErr || parityShardsErr ||
            flushMsErr || smallThreshErr || mtuErr || keepAliveErr || idleErr || udpIdleErr ||
            swinErr || cwinErr || replayWinErr
        hasInvalidNumericDraft = hasAnyError

        val normCC = QfastConfig.normalizeCongestion(qf.congestion)
        val isBrutal = normCC == "brutal"
        val isBbr = normCC == "bbr"

        val inferredPriority = qf.inferredPriority()
        val isPurePriority = qf.isPurePriority()
        val zeroRetxLabel = stringResource(R.string.qfast_priority_zero_retx_title)
        val bandwidthLabel = stringResource(R.string.qfast_priority_bandwidth_title)
        val customLabel = stringResource(R.string.qfast_priority_custom)
        val currentPriorityLabel = when {
            isPurePriority && inferredPriority == QfastConfig.DEFAULT_PRIORITY -> zeroRetxLabel
            isPurePriority && inferredPriority == QfastConfig.PRIORITY_BANDWIDTH -> bandwidthLabel
            else -> customLabel
        }

        FormTextField(
            label = stringResource(R.string.qfast_lab_psk),
            value = state.password,
            onValueChange = {
                state.password = it
                state.isPasswordError = it.isEmpty()
            },
            isError = state.isPasswordError,
            maxLines = 2
        )

        FormDropdownField(
            label = stringResource(R.string.qfast_lab_priority),
            value = currentPriorityLabel,
            options = listOf(zeroRetxLabel, bandwidthLabel),
            onValueChange = { selected ->
                val target = if (selected == bandwidthLabel) {
                    QfastConfig.PRIORITY_BANDWIDTH
                } else {
                    QfastConfig.DEFAULT_PRIORITY
                }
                applyConfig(qf.withPriority(target), syncBandwidth = true)
            }
        )

        FormDropdownField(
            label = stringResource(R.string.qfast_lab_cipher),
            value = qf.cipher,
            options = QfastConfig.CIPHER_OPTIONS,
            onValueChange = { state.qfast = qf.copy(cipher = it) }
        )

        CollapsiblePreferenceGroupHeader(
            title = stringResource(R.string.qfast_sec_advanced),
            expanded = advancedExpanded || hasAnyError,
            onExpandedChange = { advancedExpanded = it }
        )

        AnimatedVisibility(
            visible = advancedExpanded || hasAnyError,
            enter = expandVertically(),
            exit = shrinkVertically()
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FormDropdownField(
                    label = stringResource(R.string.qfast_lab_congestion),
                    value = normCC,
                    options = QfastConfig.CONGESTION_OPTIONS,
                    onValueChange = { nextCc ->
                        state.qfast = qf.copy(
                            congestion = nextCc,
                            brutalLossComp = if (nextCc == "brutal") qf.brutalLossComp else false
                        )
                    }
                )

                if (isBbr) {
                    FormDropdownField(
                        label = stringResource(R.string.qfast_lab_bbr_profile),
                        value = qf.bbrProfile,
                        options = QfastConfig.BBR_PROFILE_OPTIONS,
                        onValueChange = { state.qfast = qf.copy(bbrProfile = it) }
                    )
                }

                FormTextField(
                    label = stringResource(R.string.qfast_lab_up_mbps),
                    value = upText,
                    onValueChange = { raw ->
                        upText = raw
                        if (raw.isEmpty()) {
                            state.qfast = qf.copy(upMbps = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 0..100000 }?.let { state.qfast = qf.copy(upMbps = it) }
                        }
                    },
                    placeholder = "0",
                    isError = upErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_down_mbps),
                    value = downText,
                    onValueChange = { raw ->
                        downText = raw
                        if (raw.isEmpty()) {
                            state.qfast = qf.copy(downMbps = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 0..100000 }?.let { state.qfast = qf.copy(downMbps = it) }
                        }
                    },
                    placeholder = "0",
                    isError = downErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                if (isBrutal) {
                    SettingsSwitchItem(
                        title = stringResource(R.string.qfast_lab_loss_comp),
                        checked = qf.brutalLossComp,
                        onCheckedChange = { state.qfast = qf.copy(brutalLossComp = it) }
                    )
                }

                FormDropdownField(
                    label = stringResource(R.string.qfast_lab_fec_mode),
                    value = qf.fecMode,
                    options = QfastConfig.FEC_MODE_OPTIONS,
                    onValueChange = { state.qfast = qf.copy(fecMode = it) }
                )

                if (qf.fecMode == "auto") {
                    FormDropdownField(
                        label = stringResource(R.string.qfast_lab_fec_profile),
                        value = qf.fecProfile,
                        options = QfastConfig.FEC_PROFILE_OPTIONS,
                        onValueChange = { state.qfast = qf.copy(fecProfile = it) }
                    )
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_max_overhead),
                        value = maxOhText,
                        onValueChange = { raw ->
                            maxOhText = raw
                            if (raw.isEmpty()) {
                                state.qfast = qf.copy(fecMaxOverhead = 0)
                            } else {
                                raw.toIntOrNull()?.takeIf { it in 0..100 }?.let { state.qfast = qf.copy(fecMaxOverhead = it) }
                            }
                        },
                        placeholder = "0",
                        isError = maxOhErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                } else if (qf.fecMode == "fixed") {
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_data_shards),
                        value = dataShardsText,
                        onValueChange = { raw ->
                            dataShardsText = raw
                            raw.toIntOrNull()?.takeIf { it in 1..32 }?.let { d ->
                                state.qfast = qf.copy(fecDataShards = d)
                            }
                        },
                        isError = dataShardsErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_parity_shards),
                        value = parityShardsText,
                        onValueChange = { raw ->
                            parityShardsText = raw
                            if (raw.isEmpty()) {
                                state.qfast = qf.copy(fecParityShards = 0)
                            } else {
                                raw.toIntOrNull()?.takeIf { it in 0..32 }?.let { p ->
                                    state.qfast = qf.copy(fecParityShards = p)
                                }
                            }
                        },
                        isError = parityShardsErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                }

                if (qf.fecMode != "off") {
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_flush_ms),
                        value = flushMsText,
                        onValueChange = { raw ->
                            flushMsText = raw
                            if (raw.isEmpty() || raw == "0") {
                                state.qfast = qf.copy(fecFlushMs = 0)
                            } else {
                                raw.toIntOrNull()?.takeIf { it in 1..100 }?.let {
                                    state.qfast = qf.copy(fecFlushMs = it)
                                }
                            }
                        },
                        placeholder = "0",
                        isError = flushMsErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_small_threshold),
                        value = smallThreshText,
                        onValueChange = { raw ->
                            smallThreshText = raw
                            if (raw.isEmpty() || raw == "0") {
                                state.qfast = qf.copy(fecSmallThreshold = QfastConfig.DEFAULT_FEC_SMALL_THRESHOLD)
                            } else {
                                raw.toIntOrNull()?.takeIf { it in 64..600 }?.let {
                                    state.qfast = qf.copy(fecSmallThreshold = it)
                                }
                            }
                        },
                        placeholder = "256",
                        isError = smallThreshErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                    SettingsSwitchItem(
                        title = stringResource(R.string.qfast_lab_first_pkt_dup),
                        checked = qf.firstPktDup,
                        onCheckedChange = { state.qfast = qf.copy(firstPktDup = it) }
                    )
                }

                FormTextField(
                    label = stringResource(R.string.qfast_lab_mtu),
                    value = mtuText,
                    onValueChange = { raw ->
                        mtuText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfast = qf.copy(mtu = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in QfastConfig.MIN_MTU..QfastConfig.MAX_MTU }?.let {
                                state.qfast = qf.copy(mtu = it)
                            }
                        }
                    },
                    placeholder = "1280",
                    isError = mtuErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_keepalive),
                    value = keepAliveText,
                    onValueChange = { raw ->
                        keepAliveText = raw
                        if (raw.isEmpty()) {
                            state.qfast = qf.copy(keepAliveSec = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it >= 0 }?.let {
                                state.qfast = qf.copy(keepAliveSec = it)
                            }
                        }
                    },
                    placeholder = "10",
                    isError = keepAliveErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_idle_timeout),
                    value = idleTimeoutText,
                    onValueChange = { raw ->
                        idleTimeoutText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfast = qf.copy(idleTimeoutSec = QfastConfig.DEFAULT_IDLE_TIMEOUT_SEC)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 5..3600 }?.let {
                                state.qfast = qf.copy(idleTimeoutSec = it)
                            }
                        }
                    },
                    placeholder = "30",
                    isError = idleErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_udp_idle_timeout),
                    value = udpIdleText,
                    onValueChange = { raw ->
                        udpIdleText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfast = qf.copy(udpIdleTimeoutSec = QfastConfig.DEFAULT_UDP_IDLE_TIMEOUT_SEC)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 5..3600 }?.let {
                                state.qfast = qf.copy(udpIdleTimeoutSec = it)
                            }
                        }
                    },
                    placeholder = "60",
                    isError = udpIdleErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_stream_win_mb),
                    value = streamWinText,
                    onValueChange = { raw ->
                        streamWinText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfast = qf.copy(streamReceiveWindowMb = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 8..256 }?.let {
                                state.qfast = qf.copy(streamReceiveWindowMb = it)
                            }
                        }
                    },
                    placeholder = "0",
                    isError = swinErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_conn_win_mb),
                    value = connWinText,
                    onValueChange = { raw ->
                        connWinText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfast = qf.copy(connReceiveWindowMb = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 20..512 }?.let {
                                state.qfast = qf.copy(connReceiveWindowMb = it)
                            }
                        }
                    },
                    placeholder = "0",
                    isError = cwinErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_replay_window),
                    value = replayWinText,
                    onValueChange = { raw ->
                        replayWinText = raw
                        if (raw.isEmpty()) {
                            state.qfast = qf.copy(replayWindowSec = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it >= 0 }?.let {
                                state.qfast = qf.copy(replayWindowSec = it)
                            }
                        }
                    },
                    placeholder = "300",
                    isError = replayWinErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                TextButton(
                    onClick = {
                        val keepPriority = inferredPriority
                            ?: if (normCC == QfastConfig.CONGESTION_AUTO_BANDWIDTH) {
                                QfastConfig.PRIORITY_BANDWIDTH
                            } else {
                                QfastConfig.DEFAULT_PRIORITY
                            }
                        applyConfig(
                            qf.copy(
                                mtu = QfastConfig.DEFAULT_MTU,
                                keepAliveSec = QfastConfig.DEFAULT_KEEP_ALIVE_SEC,
                                idleTimeoutSec = QfastConfig.DEFAULT_IDLE_TIMEOUT_SEC,
                                udpIdleTimeoutSec = QfastConfig.DEFAULT_UDP_IDLE_TIMEOUT_SEC,
                                streamReceiveWindowMb = QfastConfig.DEFAULT_STREAM_WINDOW_MB,
                                connReceiveWindowMb = QfastConfig.DEFAULT_CONN_WINDOW_MB,
                                replayWindowSec = QfastConfig.DEFAULT_REPLAY_WINDOW_SEC,
                            ).withPriority(keepPriority),
                            syncBandwidth = true
                        )
                    },
                    modifier = Modifier.padding(horizontal = 16.dp)
                ) {
                    Text(stringResource(R.string.qfast_btn_reset_advanced))
                }
            }
        }
    }
}
