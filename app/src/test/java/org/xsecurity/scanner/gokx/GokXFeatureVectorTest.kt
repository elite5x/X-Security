package org.xsecurity.scanner.gokx

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class GokXFeatureVectorTest {
    @Test
    fun tracksAvailabilitySeparatelyFromZeroValues() {
        val vector = GokXFeatureVector()
        vector.setObserved(0, 0f)
        vector.setObserved(17, 0.75f)

        assertEquals(2, vector.observedFeatureCount)
        assertTrue(vector.isObserved(0))
        assertFalse(vector.isObserved(1))
        assertEquals(0f, vector.toInputArray()[1], 0f)
        assertEquals(0.75f, vector.toInputArray()[17], 0f)
    }

    @Test
    fun inputArrayIsDefensiveCopy() {
        val vector = GokXFeatureVector()
        vector.setObserved(3, 0.5f)
        val first = vector.toInputArray()
        first[3] = 1f

        assertArrayEquals(FloatArray(96).also { it[3] = 0.5f }, vector.toInputArray(), 0f)
    }

    @Test
    fun rejectsInvalidFeatureValuesAndIndices() {
        val vector = GokXFeatureVector()
        assertThrows(IllegalArgumentException::class.java) { vector.setObserved(96, 0.2f) }
        assertThrows(IllegalArgumentException::class.java) { vector.setObserved(1, Float.NaN) }
        assertThrows(IllegalArgumentException::class.java) { vector.setObserved(1, 1.01f) }
    }
}
