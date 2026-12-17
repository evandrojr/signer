/*
 * Demoiselle Framework
 * Copyright (C) 2017 SERPRO
 * ----------------------------------------------------------------------------
 * This file is part of Demoiselle Framework.
 *
 * Demoiselle Framework is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License version 3
 * as published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License version 3
 * along with this program; if not,  see <http://www.gnu.org/licenses/>
 * or write to the Free Software Foundation, Inc., 51 Franklin Street,
 * Fifth Floor, Boston, MA  02110-1301, USA.
 * ----------------------------------------------------------------------------
 * Este arquivo é parte do Framework Demoiselle.
 *
 * O Framework Demoiselle é um software livre; você pode redistribuí-lo e/ou
 * modificá-lo dentro dos termos da GNU LGPL versão 3 como publicada pela Fundação
 * do Software Livre (FSF).
 *
 * Este programa é distribuído na esperança que possa ser útil, mas SEM NENHUMA
 * GARANTIA; sem uma garantia implícita de ADEQUAÇÃO a qualquer MERCADO ou
 * APLICAÇÃO EM PARTICULAR. Veja a Licença Pública Geral GNU/LGPL em português
 * para maiores detalhes.
 *
 * Você deve ter recebido uma cópia da GNU LGPL versão 3, sob o título
 * "License.txt", junto com esse programa. Se não, acesse <http://www.gnu.org/licenses/>
 * ou escreva para a Fundação do Software Livre (FSF) Inc.,
 * 51 Franklin St, Fifth Floor, Boston, MA 02111-1301, USA.
 */

package org.demoiselle.signer.chain.icp.brasil.provider.impl;

import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Security;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.HashSet;
import java.util.Scanner;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.Base64;
import org.demoiselle.signer.chain.icp.brasil.provider.ChainICPBrasilConfig;
import org.demoiselle.signer.core.ca.provider.ProviderCA;
import org.demoiselle.signer.core.repository.ConfigurationRepo;
import org.demoiselle.signer.core.util.DisablingUtil;
import org.demoiselle.signer.core.util.Downloads;
import org.demoiselle.signer.core.util.MessagesBundle;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 * Get/Download the ICP-BRASIL's Trusted Certificate Authority Chain
 * (<a href="http://repositorio.serpro.gov.br/icp-brasil/ACcompactado.zip">ACcompactado.zip</a>)
 * from SERPRO's mirror URL.
 * <p>
 * Por padrao, esta cadeia de producao e carregada. Para desliga-la, defina:
 * {@code SIGNER_ENABLE_CHAIN_ICP_BRASIL=false} (ou selecione outro perfil via {@code SIGNER_ENV}).
 * <p>
 * A variavel de ambiente global {@code SIGNER_ENV} (prod / hom / both) tambem e respeitada
 * quando o override especifico da cadeia nao esta definido.
 */
public class ICPBrasilOnLineSerproProviderCA implements ProviderCA {

	private static final String STRING_URL_ZIP = ChainICPBrasilConfig.getInstance().getUrl_local_ac_list();
	private static final String STRING_URL_HASH = ChainICPBrasilConfig.getInstance().getUrl_local_ac_list_sha512();
	Logger LOGGER = LoggerFactory.getLogger(ICPBrasilOnLineSerproProviderCA.class);

	protected static MessagesBundle chainMessagesBundle = new MessagesBundle();

	/**
	 * return the address (mirrored by SERPRO) where is located a compacted file that contains the chain of ICP-BRASIL's trusted Certificate Authority.
	 *
	 * @return address (mirrored by SERPRO) where is located a compacted file that contains the chain of ICP-BRASIL's trusted Certificate Authority.
	 */
	public String getURLZIP() {
		return ICPBrasilOnLineSerproProviderCA.STRING_URL_ZIP;
	}

	/**
	 * return the address (mirrored by SERPRO) where is located a file that contains the hash code (SHA512)
	 * which corresponds to the file downloaded with {@link #getURLZIP()} .
	 *
	 * @return address (mirrored by SERPRO) where is located a file that contains the hash code (SHA512)
	 * which corresponds to the file downloaded with {@link #getURLZIP()} .
	 */
	public String getURLHash() {
		return ICPBrasilOnLineSerproProviderCA.STRING_URL_HASH;
	}

	/**
	 * Read Certificate Authority chain from local file.
	 * Get fresh copy if needed.
	 *
	 * @return Collection of certificates from chain.
	 */
	@Override
	public Collection<X509Certificate> getCAs() {
		if (DisablingUtil.isChainDisabled("icp-brasil")) {
			LOGGER.info("Production chain 'icp-brasil' is disabled. Skipping CA loading.");
			return new HashSet<>();
		}

		Collection<X509Certificate> result = null;
		boolean useCache = false;

		// Respeita o modo offline: quando ConfigurationRepo.isOnline() == false,
		// nao consulta hash remoto nem baixa o ZIP; usa apenas o artefato local.
		if (!ConfigurationRepo.getInstance().isOnline()) {
			LOGGER.debug("Modo offline (isOnline=false): usando ZIP local sem consulta remota.");
			Path pathZipOffline = ICPBrasilUserHomeProviderCA.FULL_PATH_ZIP;
			if (Files.exists(pathZipOffline)) {
				try (InputStream in = new FileInputStream(pathZipOffline.toString())) {
					result = getFromZip(in);
				} catch (IOException e) {
					LOGGER.warn(chainMessagesBundle.getString("error.recover.file") + e.getMessage());
				}
			} else {
				LOGGER.warn(chainMessagesBundle.getString("error.filenotfound.userhome", pathZipOffline.toString()));
			}
			if (result == null) {
				result = new HashSet<>();
			}
			return result;
		}

		try {

			// Faz o hash do checksum do arquivo, e não usa o arquivo local de propósito,
			// pois o arquivo pode ter sido corrompido e neste caso o check vai
			// dar errado e baixar novamente
			Path pathZip = ICPBrasilUserHomeProviderCA.FULL_PATH_ZIP;
			if (Files.exists(pathZip)) {

				// Baixa o hash do endereço online
				LOGGER.debug("Consulta de hash remoto (ZIP local existe): {}", getURLHash());
				long hashBefore = System.currentTimeMillis();
				int caChainTimeOut = ConfigurationRepo.getInstance().getCaChainTimeOut();
				InputStream inputStreamHash = Downloads.getInputStreamFromURL(getURLHash(), caChainTimeOut, caChainTimeOut);

				// Convert o input stream em string
				Scanner scannerOnlineHash = new Scanner(inputStreamHash);
				scannerOnlineHash.useDelimiter("\\A");
				String onlineHash = scannerOnlineHash.hasNext() ? scannerOnlineHash.next() : "";
				scannerOnlineHash.close();
				LOGGER.debug("Consulta de hash remoto concluida em {} ms", System.currentTimeMillis() - hashBefore);

				if (!onlineHash.equals("")) {

					// Gera o hash do arquivo local
					// FIXME DigestImpl.convertToHex instead of DatatypeConverter.printHexBinary
					String localZipHash = bytesToHex(checksum(new File(pathZip.toString())));

					// Pega SOMENTE o hash sem o nome do arquivo
					String onlineHashWithouFilename = onlineHash.replace(ICPBrasilUserHomeProviderCA.FILENAME_ZIP, "")
						.replaceAll(" ", "").replaceAll("\n", "");

					useCache = onlineHashWithouFilename.equalsIgnoreCase(localZipHash);
					if (useCache) {
						LOGGER.debug("Hash remoto confere com o ZIP local; download dispensado (cache valido).");
					} else {
						LOGGER.debug("Hash remoto difere do ZIP local; sera feito novo download.");
					}

				} else {
					LOGGER.warn(chainMessagesBundle.getString("error.hash.empty"));
				}
			} else {
				LOGGER.debug("ZIP local inexistente ({}); sera feito download inicial.", pathZip);
			}

			// Se não é para pegar do cache os certificados ele baixa o novo e
			// salva localmente
			if (!useCache) {
				// Baixa um novo arquivo
			LOGGER.debug(chainMessagesBundle.getString("info.file.downloading", getURLZIP()));
				long zipBefore = System.currentTimeMillis();
				int caChainTimeOut = ConfigurationRepo.getInstance().getCaChainTimeOut();
				InputStream inputStreamZip = Downloads.getInputStreamFromURL(getURLZIP(), caChainTimeOut, caChainTimeOut);

				// FIXME fails if directory does not exist
				long downloadedBytes = Files.copy(inputStreamZip, pathZip, StandardCopyOption.REPLACE_EXISTING);
				inputStreamZip.close();
				LOGGER.debug("Download do ZIP concluido: {} bytes em {} ms",
						downloadedBytes, System.currentTimeMillis() - zipBefore);
				LOGGER.debug(chainMessagesBundle.getString("info.sucess"));
			}

			// Pega os certificados locais
                        try (InputStream inputStreamZipReturn = new FileInputStream(pathZip.toString())) {
                                result = getFromZip(inputStreamZipReturn);
                        }

			LOGGER.debug(chainMessagesBundle.getString("info.recovered.certs", result.size()));

		} catch (IOException e) {
			LOGGER.warn(chainMessagesBundle.getString("error.recover.file") + e.getMessage());
		} catch (Exception e) {
			LOGGER.warn(chainMessagesBundle.getString("error.exception.recorver.chain") + e.getMessage());
		}

		if (result == null || result.isEmpty()) {
			// Online, mas nada foi obtido: sinaliza falha para o cache (R2-1) em vez de
			// devolver vazio como se fosse um conjunto legitimo. Assim o ProviderCACache
			// marca o snapshot como degradado (retry curto), em vez de cachear por 1h um
			// conjunto sem as CAs que este provider deveria fornecer.
			LOGGER.info(chainMessagesBundle.getString("info.none.certificates", getName()));
			throw new IllegalStateException("Nenhuma CA obtida do repositorio online: " + getName());
		}

		LOGGER.debug(chainMessagesBundle.getString("info.number.certificates.found", getName(), result.size()));
		return result;
	}

	/**
	 * FIXME static
	 * FIXME localize on core
	 * Calculate SHA-512 hash from file.
	 *
	 * @param input file to read from.
	 * @return byte array with calculated hash.
	 */
	public byte[] checksum(File input) {
		try (InputStream in = new FileInputStream(input)) {

			MessageDigest digest = MessageDigest.getInstance("SHA-512");
			byte[] block = new byte[4096];
			int length;
			while ((length = in.read(block)) > 0) {
				digest.update(block, 0, length);
			}
			return digest.digest();
		} catch (IOException | NoSuchAlgorithmException e) {
			e.printStackTrace();
		}

		return null;
	}

	/**
	 * Get from SERPRO mirror repository
	 *
	 * @param zip Input stream to read from
	 * @return Collection&lt;X509Certificate&gt;
	 */
	public Collection<X509Certificate> getOnline(InputStream zip) {
		Collection<X509Certificate> result = new HashSet<X509Certificate>();
		long timeBefore = 0;
		long timeAfter = 0;
		try {
			LOGGER.debug(chainMessagesBundle.getString("info.ca.online"));
			timeBefore = System.currentTimeMillis();
			result = this.getFromZip(zip);
			timeAfter = System.currentTimeMillis();
		} catch (Throwable error) {
			timeAfter = System.currentTimeMillis();
			LOGGER.warn(chainMessagesBundle.getString("error.throwable", error.getMessage()));
		} finally {
			LOGGER.debug(chainMessagesBundle.getString("info.time.total", (timeAfter - timeBefore)));
		}

		return result;
	}

	/**
	 * get Chain from file stored on local user diretory
	 *
	 * @param zip input stream to read from
	 * @return Collection&lt;X509Certificate&gt;
	 * @throws RuntimeException exception
	 */
	public Collection<X509Certificate> getFromZip(InputStream zip) throws RuntimeException {
		Collection<X509Certificate> result = new HashSet<X509Certificate>();
		InputStream in = new BufferedInputStream(zip);
		ZipInputStream zin = new ZipInputStream(in);
		ZipEntry localFile = null;
		try {
			while ((localFile = zin.getNextEntry()) != null) {
				try {
					if (!localFile.isDirectory()) {
						ByteArrayOutputStream out = new ByteArrayOutputStream();
						byte[] b = new byte[512];
						int len = 0;
						while ((len = zin.read(b)) != -1)
							out.write(b, 0, len);
						ByteArrayInputStream is = new ByteArrayInputStream(out.toByteArray());
						out.close();
						X509Certificate certificate;
						try {
							if (Security.getProvider("BC") == null) {
								Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
							}
							certificate = (X509Certificate) CertificateFactory.getInstance("X.509", "BC").generateCertificate(is);
							is.close();
							result.add(certificate);
						} catch (NoSuchProviderException e) {
							LOGGER.warn(chainMessagesBundle.getString("error.invalid.certificate") + localFile + e.getMessage());
						}
						
					}
				} catch (CertificateException error) {
					LOGGER.warn(chainMessagesBundle.getString("error.invalid.certificate") + localFile + error.getMessage());
				}
			}
		} catch (IOException error) {
			LOGGER.error(chainMessagesBundle.getString("error.stream") + error.getMessage());
			//throw new RuntimeException(chainMessagesBundle.getString("error.stream"), error);
		}
		return result;
	}

	/**
	 * This provider Name
	 */
	private String bytesToHex(byte[] hash) {
		StringBuilder hexString = new StringBuilder(2 * hash.length);
		for (int i = 0; i < hash.length; i++) {
			String hex = Integer.toHexString(0xff & hash[i]);
			if (hex.length() == 1) {
				hexString.append('0');
			}
			hexString.append(hex);
		}
		return hexString.toString().toUpperCase();
	}

	@Override
	public String getName() {
		return chainMessagesBundle.getString("info.provider.name.serpro", getURLZIP());
	}
}
