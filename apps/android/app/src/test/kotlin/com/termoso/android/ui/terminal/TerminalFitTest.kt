package com.termoso.android.ui.terminal

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TerminalFitTest {
    private fun cols(viewportW: Float, unitW: Float, sp: Int) =
        (viewportW / (unitW * sp)).toInt()

    private fun rows(viewportH: Float, unitH: Float, sp: Int) =
        (viewportH / (unitH * sp)).toInt()

    @Test
    fun alreadyFittingGridStaysUntouched() {
        // Wide viewport where 13sp already yields 95x84: no override.
        assertNull(fitFontSp(1244f, 2196f, 1f, 2f, 13))
    }

    @Test
    fun narrowPhoneGridShrinksToFit80Columns() {
        // ~49 cols at 20sp on a phone portrait viewport: must shrink.
        val fit = fitFontSp(1244f, 2196f, 1.923f, 3.846f, 20)
        // 1244 / (80 * 1.923) = 8.08 -> 8sp; check it really fits.
        assertEquals(8, fit)
        fit!!
        assertTrue(cols(1244f, 1.923f, fit) >= 80)
        assertTrue(rows(2196f, 3.846f, fit) >= 24)
    }

    @Test
    fun keyboardOpenViewportStillFits24Rows() {
        // Same phone with the keyboard open (short viewport): 22 rows at 13sp.
        val fit = fitFontSp(1244f, 1158f, 1.923f, 3.846f, 13)
        // cols need 1244/(80*1.923)=8.08->8; rows need 1158/(24*3.846)=12.5->12; min wins.
        assertEquals(8, fit)
        fit!!
        assertTrue(cols(1244f, 1.923f, fit) >= 80)
        assertTrue(rows(1158f, 3.846f, fit) >= 24)
    }

    @Test
    fun tinyViewportClampsAtMinimum() {
        val fit = fitFontSp(100f, 100f, 2f, 4f, 13)
        assertEquals(6, fit)
    }

    @Test
    fun invalidInputMeansNoOverride() {
        assertNull(fitFontSp(1244f, 2196f, 0f, 2f, 13))
        assertNull(fitFontSp(1244f, 2196f, 1f, 0f, 13))
        assertNull(fitFontSp(1244f, 2196f, 1f, 2f, 0))
    }
}
