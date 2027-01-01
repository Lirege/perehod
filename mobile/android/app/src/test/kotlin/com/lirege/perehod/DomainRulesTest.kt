package com.lirege.perehod

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DomainRulesTest {
    @Test
    fun normalizesSimpleDomain() {
        assertEquals("example.com", DomainRules.normalize("  Example.COM  "))
    }

    @Test
    fun stripsSchemePathAndWww() {
        assertEquals("youtube.com", DomainRules.normalize("https://www.YouTube.com/watch?v=1"))
        assertEquals("example.com", DomainRules.normalize("http://example.com/path"))
        assertEquals("sub.example.co.uk", DomainRules.normalize("sub.example.co.uk:443"))
        assertEquals("example.com", DomainRules.normalize("*.example.com"))
        assertEquals("example.com", DomainRules.normalize("example.com."))
    }

    @Test
    fun rejectsBadInputs() {
        assertNull(DomainRules.normalize(""))
        assertNull(DomainRules.normalize("localhost"))
        assertNull(DomainRules.normalize("bad domain.com"))
        assertNull(DomainRules.normalize("https://user:pass@example.com"))
        assertNull(DomainRules.normalize("vless://uuid@example.com:443"))
        assertNull(DomainRules.normalize("example.c"))
        assertNull(DomainRules.normalize("-bad.example.com"))
        assertNull(DomainRules.normalize("a..example.com"))
        assertNull(DomainRules.normalize("пример.рф"))
        assertNull(DomainRules.normalize("example.com:notaport"))
    }

    @Test
    fun rejectsOverlongLabel() {
        val longLabel = "a".repeat(64)
        assertNull(DomainRules.normalize("$longLabel.example.com"))
        val okLabel = "a".repeat(63)
        assertEquals("$okLabel.example.com", DomainRules.normalize("$okLabel.example.com"))
    }
}
