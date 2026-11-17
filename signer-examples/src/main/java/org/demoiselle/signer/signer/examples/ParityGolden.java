/*
 * Gera assinaturas CAdES "golden" de referência com chaves locais em memória,
 * para validação cruzada com a migração em Go (task 9.7 do assinador-icp-brasil).
 *
 * B (anexada, desanexada, por hash) e T (carimbo offline sobre a B anexada).
 */

package org.demoiselle.signer.signer.examples;

import java.io.FileOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import org.demoiselle.signer.policy.engine.factory.PolicyFactory.Policies;
import org.demoiselle.signer.policy.impl.cades.SignerAlgorithmEnum;
import org.demoiselle.signer.policy.impl.cades.pkcs7.PKCS7Signer;
import org.demoiselle.signer.policy.impl.cades.pkcs7.PKCS7TimeStampSigner;
import org.demoiselle.signer.policy.impl.cades.pkcs7.impl.CAdESTimeStampSigner;
import org.demoiselle.signer.policy.impl.cades.pkcs7.impl.CAdESSigner;
import org.demoiselle.signer.policy.impl.cades.factory.PKCS7Factory;

public class ParityGolden {

	static final String CONTENT = "MENSAGEM DE TESTE PARA PARIDADE JAVA X GO — ICP-Brasil CAdES";

	public static void main(String[] args) throws Throwable {
		Security.addProvider(new BouncyCastleProvider());

		String outDir = args.length > 0 ? args[0] : "/tmp/parity-golden";
		java.nio.file.Files.createDirectories(java.nio.file.Paths.get(outDir));

		KeyPair kp = genKey();
		X509Certificate cert = selfSigned(kp, 1001L, "Parity Signer 1");

		byte[] bAtt = attached(kp, cert, CONTENT.getBytes());
		byte[] bDet = detached(kp, cert, CONTENT.getBytes());
		byte[] bHash = hashSign(kp, cert, CONTENT.getBytes());
		byte[] bT = timed(kp, cert, bAtt);

		write(outDir, "java_b_attached.p7s", bAtt);
		write(outDir, "java_b_detached.p7s", bDet);
		write(outDir, "java_b_hash.p7s", bHash);
		write(outDir, "java_t_attached.p7s", bT);
		write(outDir, "java_signer_chain.pem", cert.getEncoded());

		System.out.println("b_attached.signers=" + signerCount(bAtt));
		System.out.println("b_attached.bytes=" + bAtt.length);
		System.out.println("b_detached.bytes=" + bDet.length);
		System.out.println("b_hash.bytes=" + bHash.length);
		System.out.println("t_attached.bytes=" + bT.length);
		System.out.println("OUT_DIR=" + outDir);
	}

	static KeyPair genKey() throws Exception {
		KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
		kpg.initialize(2048);
		return kpg.generateKeyPair();
	}

	static X509Certificate selfSigned(KeyPair kp, long serial, String cn) throws Exception {
		X500Name name = new X500Name("CN=" + cn + ", O=ICP-Brasil Teste, C=BR");
		Date notBefore = new Date(System.currentTimeMillis() - 86400000L);
		Date notAfter = new Date(System.currentTimeMillis() + 3650L * 86400000L);
		SubjectPublicKeyInfo spi = SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded());
		X509v3CertificateBuilder b = new X509v3CertificateBuilder(
				name, BigInteger.valueOf(serial), notBefore, notAfter, name, spi);
		b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
		b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
		ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
				.setProvider("BC").build(kp.getPrivate());
		return new JcaX509CertificateConverter().setProvider("BC")
				.getCertificate(b.build(signer));
	}

	static byte[] attached(KeyPair kp, X509Certificate cert, byte[] content) {
		PKCS7Signer s = PKCS7Factory.getInstance().factoryDefault();
		s.setCertificates(new Certificate[] { cert });
		s.setPrivateKey(kp.getPrivate());
		s.setSignaturePolicy(Policies.AD_RB_CADES_2_2);
		s.setAlgorithm(SignerAlgorithmEnum.SHA256withRSA);
		return s.doAttachedSign(content);
	}

	static byte[] detached(KeyPair kp, X509Certificate cert, byte[] content) {
		PKCS7Signer s = PKCS7Factory.getInstance().factoryDefault();
		s.setCertificates(new Certificate[] { cert });
		s.setPrivateKey(kp.getPrivate());
		s.setSignaturePolicy(Policies.AD_RB_CADES_2_2);
		s.setAlgorithm(SignerAlgorithmEnum.SHA256withRSA);
		return s.doDetachedSign(content);
	}

	static byte[] hashSign(KeyPair kp, X509Certificate cert, byte[] content) throws Exception {
		java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
		byte[] hash = md.digest(content);
		CAdESSigner s = (CAdESSigner) PKCS7Factory.getInstance().factoryDefault();
		s.setCertificates(new Certificate[] { cert });
		s.setPrivateKey(kp.getPrivate());
		s.setSignaturePolicy(Policies.AD_RB_CADES_2_2);
		s.setAlgorithm(SignerAlgorithmEnum.SHA256withRSA);
		s.setHash(hash);
		return s.doHashSign(hash);
	}

	static byte[] timed(KeyPair kp, X509Certificate cert, byte[] bAttached) {
		PKCS7TimeStampSigner ts = new CAdESTimeStampSigner();
		ts.setPrivateKey(kp.getPrivate());
		ts.setCertificates(new Certificate[] { cert });
		ts.setSignaturePolicy(Policies.AD_RT_CADES_2_3);
		return ts.doTimeStampForSignature(bAttached);
	}

	static int signerCount(byte[] der) throws Exception {
		org.bouncycastle.cms.CMSSignedData cms = new org.bouncycastle.cms.CMSSignedData(der);
		return cms.getSignerInfos().size();
	}

	static void write(String dir, String name, byte[] data) throws Exception {
		try (FileOutputStream fos = new FileOutputStream(dir + "/" + name)) {
			fos.write(data);
		}
	}
}
