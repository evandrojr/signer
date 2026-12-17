package org.demoiselle.signer.chain.icp.brasil.provider.impl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Date;
import java.util.List;

import org.junit.BeforeClass;
import org.junit.Test;

/**
 * Verifica que as cadeias da AC SyngularID (issue #399) estao presentes no
 * keystore interno e que cada CA chega a uma raiz ICP-Brasil com assinaturas
 * validas.
 */
public class ICPBrasilProviderCASyngularIDTest {

	private static Collection<X509Certificate> cas;

	@BeforeClass
	public static void load() {
		cas = new ICPBrasilProviderCA().getCAs();
	}

	private static List<X509Certificate> byCn(String cn) {
		List<X509Certificate> result = new ArrayList<X509Certificate>();
		for (X509Certificate c : cas) {
			if (c.getSubjectX500Principal().getName().contains("CN=" + cn + ",")
					|| c.getSubjectX500Principal().getName().endsWith("CN=" + cn)) {
				result.add(c);
			}
		}
		return result;
	}

	private static X509Certificate findIssuer(X509Certificate cert) {
		for (X509Certificate c : cas) {
			if (c.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
				try {
					cert.verify(c.getPublicKey());
					return c;
				} catch (Exception e) {
					// outro certificado com o mesmo DN; continua
				}
			}
		}
		return null;
	}

	/** Sobe ate a raiz autoassinada; retorna o tamanho da cadeia. */
	private static int chainLengthToRoot(X509Certificate cert) {
		int len = 1;
		X509Certificate cur = cert;
		while (!cur.getSubjectX500Principal().equals(cur.getIssuerX500Principal())) {
			X509Certificate issuer = findIssuer(cur);
			assertNotNull("Emissor nao encontrado para " + cur.getSubjectX500Principal(), issuer);
			cur = issuer;
			len++;
			assertTrue("Cadeia muito longa (loop?)", len < 10);
		}
		return len;
	}

	private void assertChain(String cn, int minCerts) {
		List<X509Certificate> certs = byCn(cn);
		assertFalse("CA ausente no keystore: " + cn, certs.isEmpty());
		Date now = new Date();
		boolean anyValid = false;
		for (X509Certificate c : certs) {
			assertTrue(chainLengthToRoot(c) >= minCerts);
			try {
				c.checkValidity(now);
				anyValid = true;
			} catch (Exception e) {
				// expirado; basta que exista um valido
			}
		}
		assertTrue("Nenhum certificado vigente para " + cn, anyValid);
	}

	@Test
	public void acSyngularIdV5() {
		assertChain("AC SyngularID", 2);
	}

	@Test
	public void acSyngularIdMultiplaV5() {
		assertChain("AC SyngularID Multipla", 3);
	}

	@Test
	public void acSyngularIdV12() {
		assertChain("AC SyngularID v12", 2);
	}

	@Test
	public void acSyngularIdMultiplaV12() {
		assertChain("AC SyngularID Multipla v12", 3);
	}

	@Test
	public void acSyngularIdMultiplaIssuedByAcSyngularId() {
		X509Certificate multipla = byCn("AC SyngularID Multipla").get(0);
		X509Certificate issuer = findIssuer(multipla);
		assertNotNull(issuer);
		assertEquals("AC SyngularID", cn(issuer));
	}

	private static String cn(X509Certificate c) {
		for (String part : c.getSubjectX500Principal().getName().split(",")) {
			if (part.startsWith("CN=")) {
				return part.substring(3);
			}
		}
		return null;
	}
}
