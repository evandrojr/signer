package org.demoiselle.signer.timestamp.utils;

import java.util.MissingResourceException;
import java.util.ResourceBundle;

import org.demoiselle.signer.core.util.MessagesBundle;
import org.demoiselle.signer.timestamp.configuration.TimeStampConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Generates the required settings for time stamp request.
 * Depending on the files: timestamp-config.properties or timestamp-config-default.properties.
 */
public class TimeStampConfigUtil {

	private static final Logger logger = LoggerFactory.getLogger(TimeStampConfigUtil.class);

	private static TimeStampConfigUtil instance = null;
	private static ResourceBundle bundle = null;
	private static MessagesBundle timeStampMessagesBundle = new MessagesBundle();

	private String tspHostname = "act.serpro.gov.br";
	private int tspPort = 318;
	private String tspOid= "2.16.76.1.6.2";
	private String apiAuthUrl="https://gateway.apiserpro.serpro.gov.br/token";
	//private String apiEndpointUrl="https://gateway.apiserpro.serpro.gov.br/apitimestamp-trial/v1";
	private String apiEndpointUrl="https://gateway.apiserpro.serpro.gov.br/apitimestamp/v1";

	/**
	 * @return Returns an instance of TimeStampConfig
	 */
	public static TimeStampConfigUtil getInstance() {
		if (instance == null) {
			instance = new TimeStampConfigUtil();
		}
		return instance;
	}

	public ResourceBundle getBundle(String bundleName) {
		return ResourceBundle.getBundle(bundleName);
	}

	protected TimeStampConfigUtil() {
		if (bundle == null) {
			try {
				bundle = getBundle("timestamp-config-default");
			} catch (MissingResourceException mre) {
				try {
					bundle = getBundle("timestamp-config");
				} catch (MissingResourceException e) {
					logger.error(e.getMessage());
				}
			}
		}
	}

	/**
	 * Resolves a setting: environment variable, then JVM system property, else null.
	 */
	private static String fromEnvOrProperty(String envKey, String propKey) {
		String v = System.getenv(envKey);
		if (v == null || v.trim().isEmpty()) {
			v = System.getProperty(propKey);
		}
		return (v == null || v.trim().isEmpty()) ? null : v.trim();
	}

	public String getTspHostname() {
		String ext = fromEnvOrProperty(TimeStampConfig.ENV_TIMESTAMP_TSP_HOSTNAME, TimeStampConfig.TIMESTAMP_TSP_HOSTNAME);
		if (ext != null) {
			return ext;
		}
		try {
			String varTspHostname = bundle.getString("tsp_hostname");
			if (varTspHostname!= null && !varTspHostname.isEmpty() && varTspHostname.length() >1) {
				tspHostname = varTspHostname;
			}
		} catch (MissingResourceException e) {
			logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "tspHostname"));
		}
		return tspHostname;
	}

	public int getTSPPort() {
		String ext = fromEnvOrProperty(TimeStampConfig.ENV_TIMESTAMP_TSP_PORT, TimeStampConfig.TIMESTAMP_TSP_PORT);
		if (ext != null) {
			try {
				int p = Integer.parseInt(ext);
				if (p > 0) {
					return p;
				}
			} catch (NumberFormatException e) {
				logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "tspPort"));
			}
		}
		try {
			int varTspPort = Integer.parseInt(bundle.getString("tsp_port"));
			if (varTspPort > 0) {
				tspPort = varTspPort;
			}
		} catch (MissingResourceException e) {
			logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "tspPort"));
		}
		return tspPort;
	}

	public String getTSPOid() {
		String ext = fromEnvOrProperty(TimeStampConfig.ENV_TIMESTAMP_TSP_OID, TimeStampConfig.TIMESTAMP_TSP_OID);
		if (ext != null) {
			return ext;
		}
		try {
			String varTspOid = bundle.getString("tsp_oid");
			if (varTspOid!= null && !varTspOid.isEmpty() && varTspOid.length() >1) {
				tspOid =varTspOid;
			}			
		} catch (MissingResourceException e) {
			logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "tspOid"));
		}
		return tspOid;
	}

	public String getApiAuthUrl() {
		String ext = fromEnvOrProperty(TimeStampConfig.ENV_TIMESTAMP_API_AUTH_URL, TimeStampConfig.TIMESTAMP_API_AUTH_URL);
		if (ext != null) {
			return ext;
		}
		try {
			String varApiAuthUrl = bundle.getString("api_auth_url");
			if (varApiAuthUrl!= null && !varApiAuthUrl.isEmpty() && varApiAuthUrl.length() >1) {
				apiAuthUrl =varApiAuthUrl;
			}		 
		} catch (MissingResourceException e) {
			logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "api_auth_url"));
		}
		return apiAuthUrl;
	}

	public void setApiAuthUrl(String apiAuthUrl) {
		this.apiAuthUrl = apiAuthUrl;
	}

	public String getApiEndpointUrl() {
		String ext = fromEnvOrProperty(TimeStampConfig.ENV_TIMESTAMP_API_ENDPOINT_URL, TimeStampConfig.TIMESTAMP_API_ENDPOINT_URL);
		if (ext != null) {
			return ext;
		}
		try {
			String varApiEndpointUrl = bundle.getString("api_endpoint_url");
			if (varApiEndpointUrl!= null && !varApiEndpointUrl.isEmpty() && varApiEndpointUrl.length() >1) {
				apiEndpointUrl =varApiEndpointUrl;
			}
		} catch (MissingResourceException e) {
			logger.error(timeStampMessagesBundle.getString("error.timestamp.config", "api_endpoint_url"));
		}
		return apiEndpointUrl;
	}

	public void setApiEndpointUrl(String apiEndpointUrl) {
		this.apiEndpointUrl = apiEndpointUrl;
	}
}
