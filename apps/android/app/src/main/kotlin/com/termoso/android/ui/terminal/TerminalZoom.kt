package com.termoso.android.ui.terminal

import android.content.Context
import androidx.core.content.edit

/**
 * Terminal text-size zoom delta (sp) over Settings → Terminal → Size, kept in
 * plain on-device preferences: it is a per-device choice, never synced, and it
 * survives restarts. Only explicit zoom controls ever change it — keyboard,
 * rotation and session changes must not touch it.
 */
object TerminalZoom {
    private const val PREFS = "terminal_zoom"
    private const val KEY_DELTA_SP = "zoom_delta_sp"

    fun load(context: Context): Int =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getInt(KEY_DELTA_SP, 0)

    fun save(context: Context, deltaSp: Int) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit { putInt(KEY_DELTA_SP, deltaSp) }
    }
}
