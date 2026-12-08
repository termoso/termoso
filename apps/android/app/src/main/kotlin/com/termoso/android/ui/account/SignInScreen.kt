package com.termoso.android.ui.account

import android.content.ActivityNotFoundException
import android.content.Context
import android.net.Uri
import android.content.Intent
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.termoso.android.R
import com.termoso.android.data.AccountManager
import com.termoso.android.data.AppContainer
import com.termoso.android.data.CLOUD_URL
import com.termoso.android.data.ServerChoice
import com.termoso.android.str
import com.termoso.android.ui.components.FormField
import com.termoso.android.ui.components.bringIntoViewOnFocus
import com.termoso.android.ui.components.SecretField
import com.termoso.android.ui.components.SegmentedLabel
import com.termoso.android.ui.components.SubScreen
import com.termoso.android.ui.keychain.LocalFido2
import com.termoso.android.ui.keychain.SecurityKeyListening
import com.termoso.android.ui.keychain.SecurityKeyPicker
import com.termoso.android.ui.keychain.TouchDialog
import com.termoso.android.ui.keychain.copyText
import com.termoso.android.ui.keychain.waitingHint
import com.termoso.core.Fido2Transport
import com.termoso.core.MfaMethod

/**
 * Sign in / create account against Termoso Cloud or a self-hosted server,
 * including MFA, device approval and the one-time recovery phrase.
 * [onDone] fires once the account is signed in and (for sign-up) the
 * recovery phrase was acknowledged.
 */
@Composable
fun SignInScreen(container: AppContainer, account: AccountManager, mode: AuthMode, onBack: () -> Unit, onDone: () -> Unit) {
    val vm: SignInViewModel = viewModel(key = "signIn") {
        SignInViewModel(account, mode, container.pendingSso, container::consumeSso)
    }
    val status by account.status.collectAsStateWithLifecycle()
    LaunchedEffect(mode) { if (vm.step == AuthStep.Form) vm.switchMode(mode) }

    val context = LocalContext.current
    LaunchedEffect(vm.openBrowser) {
        val url = vm.openBrowser ?: return@LaunchedEffect
        vm.browserOpened()
        if (!openSsoBrowser(context, url)) vm.browserUnavailable()
    }

    val title = when (val step = vm.step) {
        AuthStep.Form -> if (vm.mode == AuthMode.SignIn) stringResource(R.string.sign_in) else stringResource(R.string.create_account)
        is AuthStep.Mfa -> stringResource(R.string.two_factor_authentication)
        is AuthStep.DeviceApproval -> stringResource(R.string.approve_this_device)
        is AuthStep.Recovery -> stringResource(R.string.recovery_phrase)
    }
    val back: () -> Unit = when (vm.step) {
        is AuthStep.Mfa, is AuthStep.DeviceApproval -> ({ vm.cancelPending() })
        is AuthStep.Recovery -> ({})
        AuthStep.Form -> onBack
    }

    SubScreen(title = title, onBack = back) { padding ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(padding)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            when (val step = vm.step) {
                AuthStep.Form -> {
                    if (status.account != null) {
                        Text(
                            stringResource(R.string.already_signed_in_as_sign_out_from_settings, status.account?.email.orEmpty()),
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        CredentialsForm(vm, onDone)
                    }
                }
                is AuthStep.Mfa -> MfaForm(vm, step, onDone)
                is AuthStep.DeviceApproval -> ApprovalForm(vm, step, onDone)
                is AuthStep.Recovery -> RecoveryPhrase(vm, step, onDone)
            }
            vm.error?.let { ErrorLine(it) }
            vm.updateRequired?.let { UpdateRequiredCard(it) }
            Spacer(Modifier.height(16.dp))
        }
    }
    vm.captchaUrl?.let { url ->
        CaptchaSheet(serverUrl = url, onToken = vm::solveCaptcha, onDismiss = vm::dismissCaptcha)
    }
}

/** Opens [url] in a Custom Tab (falls back to the default browser); false when no browser exists. */
private fun openSsoBrowser(context: Context, url: String): Boolean =
    try {
        CustomTabsIntent.Builder().setShowTitle(true).build().launchUrl(context, Uri.parse(url))
        true
    } catch (_: ActivityNotFoundException) {
        false
    }

@Composable
private fun CredentialsForm(vm: SignInViewModel, onDone: () -> Unit) {
    val sso = vm.sso
    if (sso is SsoState.Waiting) {
        SsoWaiting(sso, onReopen = { vm.reopenBrowser() }, onCancel = { vm.cancelSso() })
        return
    }
    val verified = sso as? SsoState.Verified
    // The server and mode are fixed by the verified identity; only the local password is left to enter.
    if (verified == null) {
        val modes = listOf(AuthMode.SignIn to stringResource(R.string.sign_in), AuthMode.Register to stringResource(R.string.create_account))
            .filter { !vm.ssoOnly || it.first == AuthMode.SignIn }
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            modes.forEachIndexed { i, (m, label) ->
                SegmentedButton(
                    selected = vm.mode == m,
                    onClick = { vm.switchMode(m) },
                    shape = SegmentedButtonDefaults.itemShape(i, modes.size),
                    enabled = !vm.busy,
                ) { SegmentedLabel(label) }
            }
        }

        Text(stringResource(R.string.server), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        val servers = listOf(ServerChoice.Cloud to "Termoso Cloud", ServerChoice.SelfHosted to stringResource(R.string.self_hosted))
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            servers.forEachIndexed { i, (s, label) ->
                SegmentedButton(
                    selected = vm.server == s,
                    onClick = { vm.chooseServer(s) },
                    shape = SegmentedButtonDefaults.itemShape(i, servers.size),
                    enabled = !vm.busy,
                ) { SegmentedLabel(label) }
            }
        }
        when (vm.server) {
            ServerChoice.Cloud -> Text(
                stringResource(R.string.cloud_server_blurb, CLOUD_URL.removePrefix("https://")),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            ServerChoice.SelfHosted -> {
                FormField(
                    value = vm.serverUrl,
                    onChange = vm::editServerUrl,
                    label = stringResource(R.string.server_address),
                    placeholder = "https://termoso.example.com",
                    keyboard = KeyboardType.Uri,
                    enabled = !vm.busy,
                )
                ServerProbeLine(vm.probe)
            }
        }
    }

    Text(stringResource(R.string.account), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    if (verified != null) {
        SsoVerifiedBanner(verified, onChange = { vm.cancelSso() })
    } else {
        FormField(value = vm.email, onChange = { vm.email = it }, label = stringResource(R.string.email), keyboard = KeyboardType.Email, enabled = !vm.busy)
        LaunchedEffect(vm.email) {
            kotlinx.coroutines.delay(600)
            vm.discover()
        }
        vm.domainIdp?.let { idp ->
            if (vm.mode == AuthMode.SignIn) {
                Text(
                    vm.domainTeamName?.let { stringResource(R.string.org_uses_sso, it) } ?: stringResource(R.string.org_uses_sso_generic),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
        }
        if (vm.ssoOnly) {
            Text(stringResource(R.string.server_sso_only), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
        }
    }
    if (!vm.passwordHidden) {
        SecretField(
            value = vm.password,
            onChange = { vm.password = it },
            label = when {
                verified != null -> stringResource(R.string.termoso_password)
                vm.mode == AuthMode.Register -> stringResource(R.string.master_password)
                else -> stringResource(R.string.password)
            },
            enabled = !vm.busy,
        )
    }
    if (vm.mode == AuthMode.Register) {
        SecretField(value = vm.confirm, onChange = { vm.confirm = it }, label = stringResource(R.string.confirm_password), enabled = !vm.busy)
        OutlinedTextField(
            value = vm.displayName,
            onValueChange = { vm.displayName = it },
            label = { Text(stringResource(R.string.display_name_optional)) },
            singleLine = true,
            enabled = !vm.busy,
            modifier = Modifier.fillMaxWidth().bringIntoViewOnFocus(),
            keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Words, autoCorrectEnabled = false),
        )
        if (vm.needsInvite || vm.invite.isNotEmpty()) {
            FormField(value = vm.invite, onChange = { vm.invite = it }, label = stringResource(R.string.invitation_token), enabled = !vm.busy)
        }
    }
    val hint = when {
        verified != null && vm.mode == AuthMode.Register -> R.string.sso_password_hint_register
        verified != null -> R.string.sso_password_hint_sign_in
        vm.mode == AuthMode.Register -> R.string.your_master_password_protects_your_encryption_keys_and
        else -> null
    }
    if (hint != null) {
        Text(stringResource(hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    Spacer(Modifier.height(4.dp))
    val domainIdp = vm.domainIdp
    if (vm.passwordHidden && domainIdp != null) {
        BusyButton(
            text = stringResource(R.string.continue_with, domainIdp.name),
            busy = vm.busy,
            onClick = { vm.startSso(domainIdp) },
        )
        if (!vm.domainSsoRequired && !vm.ssoOnly) {
            TextButton(onClick = { vm.passwordAnyway = true }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.sign_in_with_password_instead))
            }
        }
    } else if (!vm.passwordHidden) {
        BusyButton(
            text = if (vm.mode == AuthMode.SignIn) stringResource(R.string.sign_in) else stringResource(R.string.create_account),
            busy = vm.busy,
            onClick = { vm.submit(onDone) },
        )
    }

    val providers = vm.ssoProviders
    if (verified == null && providers.isNotEmpty()) {
        Text(
            stringResource(R.string.or),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
        providers.forEach { provider ->
            OutlinedButton(
                onClick = { vm.startSso(provider) },
                enabled = !vm.busy,
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.continue_with, provider.name)) }
        }
    }
}

@Composable
private fun SsoWaiting(state: SsoState.Waiting, onReopen: () -> Unit, onCancel: () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .padding(20.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 2.dp)
        Text(stringResource(R.string.sso_finish_in_browser, state.provider.name), textAlign = TextAlign.Center)
        Text(
            stringResource(R.string.sso_waiting_hint),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onReopen) { Text(stringResource(R.string.open_browser_again)) }
            TextButton(onClick = onCancel) { Text(stringResource(R.string.cancel)) }
        }
    }
}

@Composable
private fun SsoVerifiedBanner(state: SsoState.Verified, onChange: () -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
        Column(Modifier.weight(1f)) {
            Text(state.email, style = MaterialTheme.typography.bodyMedium, maxLines = 1)
            Text(
                stringResource(R.string.sso_verified_with, state.provider.name),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        TextButton(onClick = onChange) { Text(stringResource(R.string.change)) }
    }
}

@Composable
private fun ServerProbeLine(probe: ServerProbe) {
    when (probe) {
        ServerProbe.Idle -> {}
        ServerProbe.Checking -> Row(verticalAlignment = Alignment.CenterVertically) {
            CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
            Spacer(Modifier.width(8.dp))
            Text(stringResource(R.string.checking_server), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        is ServerProbe.Ok -> Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Check, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(
                "${probe.card.name} ${probe.card.version} · " +
                    (if (probe.card.registrationOpen) stringResource(R.string.registration_open) else stringResource(R.string.invite_only)) +
                    (if (probe.card.email) "" else stringResource(R.string.sep_no_email)),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        is ServerProbe.Failed -> Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.ErrorOutline, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
            Spacer(Modifier.width(6.dp))
            Text(probe.message, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
        }
    }
}

private fun MfaMethod.label(): String = when (this) {
    MfaMethod.TOTP -> str(R.string.authenticator_app)
    MfaMethod.BACKUP_CODE -> str(R.string.backup_code)
    MfaMethod.EMAIL -> str(R.string.email_code)
    MfaMethod.WEBAUTHN -> str(R.string.security_key)
}

@Composable
private fun MfaForm(vm: SignInViewModel, step: AuthStep.Mfa, onDone: () -> Unit) {
    Text(
        stringResource(R.string.your_account_has_two_factor_authentication_turned_on),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        step.methods.forEach { m ->
            FilterChip(
                selected = vm.mfaMethod == m,
                onClick = { vm.pickMethod(m) },
                label = { Text(m.label()) },
                enabled = !vm.busy,
            )
        }
    }
    when (vm.mfaMethod) {
        null -> {}
        MfaMethod.WEBAUTHN -> SecurityKeyMfa(vm, onDone)
        MfaMethod.EMAIL -> {
            if (!vm.emailCodeSent) {
                OutlinedButton(onClick = vm::sendEmailCode, enabled = !vm.busy) { Text(stringResource(R.string.send_code_by_email)) }
            } else {
                Text(stringResource(R.string.we_emailed_you_a_code), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                CodeField(vm, stringResource(R.string.email_code), KeyboardType.Number)
                TextButton(onClick = vm::sendEmailCode, enabled = !vm.busy) { Text(stringResource(R.string.send_again)) }
            }
        }
        MfaMethod.TOTP -> CodeField(vm, stringResource(R.string.s_6_digit_code), KeyboardType.Number)
        MfaMethod.BACKUP_CODE -> CodeField(vm, stringResource(R.string.backup_code), KeyboardType.Ascii)
    }
    val canVerify = vm.mfaMethod != null && vm.mfaMethod != MfaMethod.WEBAUTHN &&
        (vm.mfaMethod != MfaMethod.EMAIL || vm.emailCodeSent)
    if (canVerify) {
        BusyButton(text = stringResource(R.string.verify), busy = vm.busy, onClick = { vm.submitMfa(onDone) })
    }
    TextButton(onClick = vm::cancelPending, enabled = !vm.busy) { Text(stringResource(R.string.cancel)) }
}

/**
 * Second factor with a FIDO2 key over USB or NFC. Nothing to type: the
 * attached token signs the server's challenge inside Rust; the only input is
 * the key's PIN when the server asks for user verification.
 */
@Composable
private fun SecurityKeyMfa(vm: SignInViewModel, onDone: () -> Unit) {
    val fido2 = LocalFido2.current
    val devices by fido2.devices.collectAsStateWithLifecycle()
    val pending by fido2.usbPending.collectAsStateWithLifecycle()
    val device = devices.firstOrNull { it.id == vm.skDeviceId } ?: devices.singleOrNull()

    SecurityKeyListening(fido2)
    SecurityKeyPicker(
        devices = devices,
        selected = vm.skDeviceId,
        pending = pending,
        hint = fido2.waitingHint(),
        onSelect = { vm.skDeviceId = it },
        onRefresh = fido2::refreshUsb,
    )
    SecretField(
        vm.skPin,
        { vm.skPin = it },
        if (device?.pinSet == false) stringResource(R.string.security_key_pin_none_set) else stringResource(R.string.security_key_pin),
        enabled = !vm.busy,
    )
    Text(
        stringResource(R.string.the_key_signs_a_one_time_challenge_from),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    BusyButton(
        text = stringResource(R.string.use_security_key),
        busy = vm.busy,
        enabled = devices.isNotEmpty(),
        onClick = { vm.submitSecurityKey(onDone) },
    )
    if (vm.busy) TouchDialog(touch = vm.skTouch, transportNfc = device?.transport == Fido2Transport.NFC)
}

@Composable
private fun ApprovalForm(vm: SignInViewModel, step: AuthStep.DeviceApproval, onDone: () -> Unit) {
    Text(
        stringResource(R.string.this_is_a_new_device_for_your_account, step.emailHint),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    CodeField(vm, stringResource(R.string.code_from_the_email), KeyboardType.Number)
    BusyButton(text = stringResource(R.string.approve_device), busy = vm.busy, onClick = { vm.submitApproval(onDone) })
    Row {
        TextButton(onClick = vm::resendApproval, enabled = !vm.busy) { Text(stringResource(R.string.send_again)) }
        Spacer(Modifier.weight(1f))
        TextButton(onClick = vm::cancelPending, enabled = !vm.busy) { Text(stringResource(R.string.cancel)) }
    }
}

@Composable
private fun RecoveryPhrase(vm: SignInViewModel, step: AuthStep.Recovery, onDone: () -> Unit) {
    val context = LocalContext.current
    Text(
        stringResource(R.string.write_these_words_down_and_keep_them_somewhere),
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
    val words = step.phrase.trim().split(Regex("\\s+"))
    Column(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerHigh)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        words.chunked(3).forEachIndexed { row, chunk ->
            Row(Modifier.fillMaxWidth()) {
                chunk.forEachIndexed { col, word ->
                    Text(
                        "${row * 3 + col + 1}. $word",
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
        }
    }
    OutlinedButton(onClick = { copyText(context, str(R.string.termoso_recovery_phrase), step.phrase, sensitive = true) }) {
        Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text(stringResource(R.string.copy))
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = vm.recoverySaved, onCheckedChange = { vm.recoverySaved = it })
        Text(stringResource(R.string.i_have_saved_my_recovery_phrase), modifier = Modifier.weight(1f))
    }
    Button(
        onClick = onDone,
        enabled = vm.recoverySaved,
        modifier = Modifier.fillMaxWidth().height(48.dp),
        shape = RoundedCornerShape(12.dp),
    ) { Text(stringResource(R.string.continue_)) }
}

@Composable
private fun CodeField(vm: SignInViewModel, label: String, keyboard: KeyboardType) {
    FormField(value = vm.code, onChange = { vm.code = it }, label = label, keyboard = keyboard, enabled = !vm.busy)
}

@Composable
private fun BusyButton(text: String, busy: Boolean, onClick: () -> Unit, enabled: Boolean = true) {
    Button(
        onClick = onClick,
        enabled = !busy && enabled,
        modifier = Modifier.fillMaxWidth().height(48.dp),
        shape = RoundedCornerShape(12.dp),
    ) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
        } else {
            Text(text)
        }
    }
}

@Composable
private fun UpdateRequiredCard(detail: String) {
    val ctx = LocalContext.current
    Column(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Text(stringResource(R.string.update_termoso_to_sign_in), style = MaterialTheme.typography.titleSmall, textAlign = TextAlign.Center)
        Spacer(Modifier.height(4.dp))
        Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
        Spacer(Modifier.height(8.dp))
        Button(onClick = { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://termoso.dev/#download"))) }) {
            Text(stringResource(R.string.download))
        }
    }
}

@Composable
private fun ErrorLine(text: String) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.ErrorOutline, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text(text, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.Start)
    }
}
