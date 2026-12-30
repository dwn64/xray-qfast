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
import com.v2ray.ang.dto.entities.QfastV2Config
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.toast
import com.v2ray.ang.ui.mobile.compose.CollapsiblePreferenceGroupHeader
import com.v2ray.ang.ui.mobile.compose.FormDropdownField
import com.v2ray.ang.ui.mobile.compose.FormTextField
import com.v2ray.ang.ui.mobile.compose.SettingsSwitchItem

class ServerQfastV2Activity : BaseServerActivity() {

    override val serverConfigType: EConfigType = EConfigType.QFASTV2

    @Composable
    override fun ScreenContent() {
        val uiState = rememberSaveable(saver = ServerUiState.Saver) {
            ServerUiState.from(initialConfig = initialConfig)
        }.apply {
            configType = EConfigType.QFASTV2
            network = NetworkType.QFASTV2.type
            streamSecurity = "none"
        }

        ServerEditorScaffold(
            title = "QFast V2",
            state = uiState,
            onSaveClick = { saveServer(uiState) }
        ) {
            CommonBasicFields(uiState)
            QfastV2ProtocolFields(uiState)
        }
    }

    private var hasInvalidNumericDraft: Boolean = false

    override fun validateProtocolConfig(config: ProfileItem): Boolean {
        val port = config.serverPort?.toIntOrNull() ?: 0
        if (port !in 1..65535 || config.password.isNullOrEmpty()) {
            return false
        }
        if (hasInvalidNumericDraft) {
            toast(R.string.qfastv2_err_invalid_fields)
            return false
        }
        config.network = NetworkType.QFASTV2.type
        config.security = "none"
        config.qfastv2 = (config.qfastv2 ?: QfastV2Config.default()).normalized()
        return true
    }

    private fun intOrBlank(value: Int): String = if (value == 0) "" else value.toString()

    private fun maxMtuOrBlank(value: Int): String =
        if (value == 0 || value == QfastV2Config.DEFAULT_MAX_MTU) "" else value.toString()

    @Composable
    private fun QfastV2ProtocolFields(state: ServerUiState) {
        val qf = state.qfastv2
        val stateKey = editGuid.ifEmpty { initialConfig.hashCode().toString() }

        var upText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.upMbps)) }
        var downText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.downMbps)) }
        var maxOhText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.fecMaxOverhead)) }
        var maxMtuText by rememberSaveable(stateKey) { mutableStateOf(maxMtuOrBlank(qf.maxMtu)) }
        var keepAliveText by rememberSaveable(stateKey) { mutableStateOf(qf.keepAliveSec.toString()) }
        var idleTimeoutText by rememberSaveable(stateKey) { mutableStateOf(qf.idleTimeoutSec.toString()) }
        var udpIdleText by rememberSaveable(stateKey) { mutableStateOf(qf.udpIdleTimeoutSec.toString()) }
        var streamWinText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.streamReceiveWindowMb)) }
        var connWinText by rememberSaveable(stateKey) { mutableStateOf(intOrBlank(qf.connReceiveWindowMb)) }
        var replayWinText by rememberSaveable(stateKey) { mutableStateOf(qf.replayWindowSec.toString()) }

        var advancedExpanded by rememberSaveable(stateKey) {
            mutableStateOf(qf.hasAdvancedOverrides())
        }

        fun applyConfig(next: QfastV2Config) {
            state.qfastv2 = next
            upText = intOrBlank(next.upMbps)
            downText = intOrBlank(next.downMbps)
            maxOhText = intOrBlank(next.fecMaxOverhead)
            maxMtuText = maxMtuOrBlank(next.maxMtu)
            keepAliveText = next.keepAliveSec.toString()
            idleTimeoutText = next.idleTimeoutSec.toString()
            udpIdleText = next.udpIdleTimeoutSec.toString()
            streamWinText = intOrBlank(next.streamReceiveWindowMb)
            connWinText = intOrBlank(next.connReceiveWindowMb)
            replayWinText = next.replayWindowSec.toString()
        }

        val normCipher = QfastV2Config.normalizeCipher(qf.cipher)
        val normPriority = QfastV2Config.normalizePriority(qf.priority)
        val normCC = QfastV2Config.normalizeCongestion(qf.congestion)
        val normFecMode = QfastV2Config.normalizeFecMode(qf.fecMode)
        val isBrutal = normCC == QfastV2Config.CONGESTION_BRUTAL

        val upErr = upText.isNotEmpty() && (upText.toIntOrNull()?.let { it !in 0..100000 } ?: true)
        val downErr = downText.isNotEmpty() && (downText.toIntOrNull()?.let { it !in 0..100000 } ?: true)
        val maxOhErr = normFecMode == QfastV2Config.DEFAULT_FEC_MODE && maxOhText.isNotEmpty() &&
            (maxOhText.toIntOrNull()?.let { it !in 0..100 } ?: true)
        val maxMtuErr = maxMtuText.isNotEmpty() &&
            (maxMtuText.toIntOrNull()?.let { it != 0 && it !in QfastV2Config.MIN_MAX_MTU..QfastV2Config.DEFAULT_MAX_MTU } ?: true)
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

        val hasAnyError = upErr || downErr || maxOhErr || maxMtuErr || keepAliveErr ||
            idleErr || udpIdleErr || swinErr || cwinErr || replayWinErr
        hasInvalidNumericDraft = hasAnyError

        val zeroRetxLabel = stringResource(R.string.qfast_priority_zero_retx_title)
        val bandwidthLabel = stringResource(R.string.qfast_priority_bandwidth_title)
        val currentPriorityLabel = if (normPriority == QfastV2Config.PRIORITY_BANDWIDTH) {
            bandwidthLabel
        } else {
            zeroRetxLabel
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
                    QfastV2Config.PRIORITY_BANDWIDTH
                } else {
                    QfastV2Config.DEFAULT_PRIORITY
                }
                state.qfastv2 = qf.copy(priority = target)
            }
        )

        FormDropdownField(
            label = stringResource(R.string.qfast_lab_cipher),
            value = normCipher,
            options = QfastV2Config.CIPHER_OPTIONS,
            onValueChange = { state.qfastv2 = qf.copy(cipher = it) }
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
                    options = QfastV2Config.CONGESTION_OPTIONS,
                    onValueChange = { nextCc ->
                        state.qfastv2 = qf.copy(
                            congestion = nextCc,
                            brutalLossComp = if (nextCc == QfastV2Config.CONGESTION_BRUTAL) qf.brutalLossComp else false
                        )
                    }
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_up_mbps),
                    value = upText,
                    onValueChange = { raw ->
                        upText = raw
                        if (raw.isEmpty()) {
                            state.qfastv2 = qf.copy(upMbps = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 0..100000 }?.let { state.qfastv2 = qf.copy(upMbps = it) }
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
                            state.qfastv2 = qf.copy(downMbps = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 0..100000 }?.let { state.qfastv2 = qf.copy(downMbps = it) }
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
                        onCheckedChange = { state.qfastv2 = qf.copy(brutalLossComp = it) }
                    )
                }

                FormDropdownField(
                    label = stringResource(R.string.qfast_lab_fec_mode),
                    value = normFecMode,
                    options = QfastV2Config.FEC_MODE_OPTIONS,
                    onValueChange = { nextMode ->
                        if (nextMode == QfastV2Config.FEC_MODE_OFF) {
                            maxOhText = ""
                            state.qfastv2 = qf.copy(fecMode = nextMode, fecMaxOverhead = 0)
                        } else {
                            state.qfastv2 = qf.copy(fecMode = nextMode)
                        }
                    }
                )

                if (normFecMode == QfastV2Config.DEFAULT_FEC_MODE) {
                    FormTextField(
                        label = stringResource(R.string.qfast_lab_fec_max_overhead),
                        value = maxOhText,
                        onValueChange = { raw ->
                            maxOhText = raw
                            if (raw.isEmpty()) {
                                state.qfastv2 = qf.copy(fecMaxOverhead = 0)
                            } else {
                                raw.toIntOrNull()?.takeIf { it in 0..100 }?.let { state.qfastv2 = qf.copy(fecMaxOverhead = it) }
                            }
                        },
                        placeholder = "0",
                        isError = maxOhErr,
                        keyboardType = KeyboardType.Number,
                        maxLines = 1
                    )
                }

                FormTextField(
                    label = stringResource(R.string.qfast_lab_max_mtu),
                    value = maxMtuText,
                    onValueChange = { raw ->
                        maxMtuText = raw
                        if (raw.isEmpty() || raw == "0") {
                            state.qfastv2 = qf.copy(maxMtu = QfastV2Config.DEFAULT_MAX_MTU_UNSET)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in QfastV2Config.MIN_MAX_MTU..QfastV2Config.DEFAULT_MAX_MTU }?.let {
                                state.qfastv2 = qf.copy(maxMtu = it)
                            }
                        }
                    },
                    placeholder = QfastV2Config.DEFAULT_MAX_MTU.toString(),
                    isError = maxMtuErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                FormTextField(
                    label = stringResource(R.string.qfast_lab_keepalive),
                    value = keepAliveText,
                    onValueChange = { raw ->
                        keepAliveText = raw
                        if (raw.isEmpty()) {
                            state.qfastv2 = qf.copy(keepAliveSec = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it >= 0 }?.let {
                                state.qfastv2 = qf.copy(keepAliveSec = it)
                            }
                        }
                    },
                    placeholder = QfastV2Config.DEFAULT_KEEP_ALIVE_SEC.toString(),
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
                            state.qfastv2 = qf.copy(idleTimeoutSec = QfastV2Config.DEFAULT_IDLE_TIMEOUT_SEC)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 5..3600 }?.let {
                                state.qfastv2 = qf.copy(idleTimeoutSec = it)
                            }
                        }
                    },
                    placeholder = QfastV2Config.DEFAULT_IDLE_TIMEOUT_SEC.toString(),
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
                            state.qfastv2 = qf.copy(udpIdleTimeoutSec = QfastV2Config.DEFAULT_UDP_IDLE_TIMEOUT_SEC)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 5..3600 }?.let {
                                state.qfastv2 = qf.copy(udpIdleTimeoutSec = it)
                            }
                        }
                    },
                    placeholder = QfastV2Config.DEFAULT_UDP_IDLE_TIMEOUT_SEC.toString(),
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
                            state.qfastv2 = qf.copy(streamReceiveWindowMb = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 8..256 }?.let {
                                state.qfastv2 = qf.copy(streamReceiveWindowMb = it)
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
                            state.qfastv2 = qf.copy(connReceiveWindowMb = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it in 20..512 }?.let {
                                state.qfastv2 = qf.copy(connReceiveWindowMb = it)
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
                            state.qfastv2 = qf.copy(replayWindowSec = 0)
                        } else {
                            raw.toIntOrNull()?.takeIf { it >= 0 }?.let {
                                state.qfastv2 = qf.copy(replayWindowSec = it)
                            }
                        }
                    },
                    placeholder = QfastV2Config.DEFAULT_REPLAY_WINDOW_SEC.toString(),
                    isError = replayWinErr,
                    keyboardType = KeyboardType.Number,
                    maxLines = 1
                )

                TextButton(
                    onClick = {
                        applyConfig(QfastV2Config(cipher = normCipher, priority = normPriority))
                    },
                    modifier = Modifier.padding(horizontal = 16.dp)
                ) {
                    Text(stringResource(R.string.qfast_btn_reset_advanced))
                }
            }
        }
    }
}
