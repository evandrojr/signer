package main

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type MavenMetadata struct {
	GroupId    string `xml:"groupId"`
	ArtifactId string `xml:"artifactId"`
	Versioning struct {
		LastUpdated string `xml:"lastUpdated"`
		Snapshot    struct {
			Timestamp   string `xml:"timestamp"`
			BuildNumber int    `xml:"buildNumber"`
		} `xml:"snapshot"`
		SnapshotVersions []struct {
			Classifier string `xml:"classifier"`
			Extension  string `xml:"extension"`
			Value      string `xml:"value"`
			Updated    string `xml:"updated"`
		} `xml:"snapshotVersions>snapshotVersion"`
	} `xml:"versioning"`
	Version string `xml:"version"`
}

var modules = []ModuleDef{
	{dir: "bom", artifact: "bom"},
	{dir: "parent", artifact: "parent"},
	{dir: "core", artifact: "signer-core"},
	{dir: "cryptography", artifact: "signer-cryptography"},
	{dir: "chain-icp-brasil", artifact: "chain-icp-brasil"},
	{dir: "chain-icp-brasil-homolog", artifact: "chain-icp-brasil-homolog"},
	{dir: "chain-iti", artifact: "chain-iti"},
	{dir: "chain-iti-homolog", artifact: "chain-iti-homolog"},
	{dir: "chain-serpro-neosigner", artifact: "chain-serpro-neosigner"},
	{dir: "policy-engine", artifact: "policy-engine"},
	{dir: "policy-impl-cades", artifact: "policy-impl-cades"},
	{dir: "policy-impl-pades", artifact: "policy-impl-pades"},
	{dir: "policy-impl-xades", artifact: "policy-impl-xades"},
	{dir: "signer-xmldsig", artifact: "signer-xmldsig"},
	{dir: "timestamp", artifact: "signer-timestamp"},
}

type ModuleDef struct {
	dir      string
	artifact string
}

type ModuleReport struct {
	Module    ModuleDef
	Exists    bool
	Version   string
	BuildTs   string
	BuildNum  int
	Files     []FileCheck
	Error     string
}

type FileCheck struct {
	Name   string
	Status string // ok, missing, error
}

const (
	snapshotsBase   = "https://central.sonatype.com/repository/maven-snapshots"
	centralBase     = "https://repo1.maven.org/maven2"
	serproNexusBase = "https://nexus.aic.serpro.gov.br/repository/public"
)

func runCommand(cmd *exec.Cmd) error {
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func deployWithRetry(wd string, args []string, target string) error {
	maxRetries := 20
	var lastErr error

	for retry := 0; retry < maxRetries; retry++ {
		if retry > 0 {
			fmt.Printf("\n🔄 Tentativa %d de %d (%s)...\n", retry+1, maxRetries, target)
			time.Sleep(15 * time.Second)
		}

		cmd := exec.Command("mvn", args...)
		cmd.Dir = wd
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr

		err := cmd.Run()
		if err == nil {
			return nil
		}
		lastErr = err
		fmt.Printf("⚠️  Falha na tentativa %d (%s): %v\n", retry+1, target, err)
	}

	return fmt.Errorf("publicação no %s falhou após %d tentativas: %v", target, maxRetries, lastErr)
}

func setupJavaEnv() {
	if os.Getenv("JAVA_HOME") == "" {
		javaBin, err := exec.LookPath("java")
		if err != nil {
			return
		}
		resolved, err := filepath.EvalSymlinks(javaBin)
		if err != nil {
			resolved = javaBin
		}
		javaHome := filepath.Dir(filepath.Dir(resolved))
		os.Setenv("JAVA_HOME", javaHome)
	}
	if javaHome := os.Getenv("JAVA_HOME"); javaHome != "" {
		os.Setenv("PATH", filepath.Join(javaHome, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
}

func readVersion(wd string) string {
	data, err := os.ReadFile(filepath.Join(wd, "pom.xml"))
	if err != nil {
		return ""
	}
	s := string(data)
	marker := "<version>"
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	s = s[i+len(marker):]
	j := strings.Index(s, "</version>")
	if j < 0 {
		return ""
	}
	v := strings.TrimSpace(s[:j])
	if v == "4.6.2-SNAPSHOT" {
		return "4.6.2"
	}
	v = strings.TrimSuffix(v, "-SNAPSHOT")
	return v
}

func checkFile(url string) string {
	const maxAttempts = 4
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err := http.Get(url)
		if err != nil {
			return fmt.Sprintf("erro: %v", err)
		}
		status := resp.StatusCode
		resp.Body.Close()

		if status == http.StatusOK {
			time.Sleep(time.Second)
			return "ok"
		}
		if status == http.StatusTooManyRequests && attempt < maxAttempts {
			time.Sleep(time.Duration(5*attempt) * time.Second)
			continue
		}
		return fmt.Sprintf("HTTP %d", status)
	}
	return "HTTP 429"
}

func verifyModule(artifact, version string, isRelease bool, repositoryBase string) ModuleReport {
	r := ModuleReport{Module: ModuleDef{artifact: artifact}}

	if isRelease {
		r = checkRelease(artifact, version, repositoryBase)
	} else {
		r = checkSnapshot(artifact, version, repositoryBase)
	}
	return r
}

func checkSnapshot(artifact, version string, repositoryBase string) ModuleReport {
	r := ModuleReport{}
	r.Module = ModuleDef{artifact: artifact}

	metaURL := fmt.Sprintf("%s/org/demoiselle/signer/%s/%s-SNAPSHOT/maven-metadata.xml", repositoryBase, artifact, version)
	resp, err := http.Get(metaURL)
	if err != nil {
		r.Error = fmt.Sprintf("erro ao acessar repositório: %v", err)
		return r
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		r.Error = fmt.Sprintf("HTTP %d ao acessar metadados", resp.StatusCode)
		return r
	}

	var meta MavenMetadata
	if err := xml.NewDecoder(resp.Body).Decode(&meta); err != nil {
		r.Error = fmt.Sprintf("erro ao decodificar XML: %v", err)
		return r
	}

	if len(meta.Versioning.SnapshotVersions) == 0 {
		r.Error = "nenhuma versão snapshot encontrada"
		return r
	}

	r.Exists = true
	r.Version = meta.Version
	r.BuildTs = meta.Versioning.Snapshot.Timestamp
	r.BuildNum = meta.Versioning.Snapshot.BuildNumber

	for _, sv := range meta.Versioning.SnapshotVersions {
		ext := sv.Extension
		display := ext
		if sv.Classifier != "" {
			display = sv.Classifier + "." + ext
		}

		fullName := artifact + "-" + sv.Value
		if sv.Classifier != "" {
			fullName += "-" + sv.Classifier
		}
		fullName += "." + ext

		fileURL := fmt.Sprintf("%s/org/demoiselle/signer/%s/%s-SNAPSHOT/%s", repositoryBase, artifact, version, fullName)
		status := checkFile(fileURL)
		r.Files = append(r.Files, FileCheck{Name: display, Status: status})
	}

	return r
}

func checkRelease(artifact, version string, repositoryBase string) ModuleReport {
	r := ModuleReport{}
	r.Module = ModuleDef{artifact: artifact}

	baseURL := fmt.Sprintf("%s/org/demoiselle/signer/%s/%s", repositoryBase, artifact, version)

	suffixes := []struct {
		path string
		name string
	}{
		{fmt.Sprintf("/%s-%s.pom", artifact, version), "pom"},
		{fmt.Sprintf("/%s-%s.jar", artifact, version), "jar"},
		{fmt.Sprintf("/%s-%s-sources.jar", artifact, version), "sources.jar"},
		{fmt.Sprintf("/%s-%s.pom.asc", artifact, version), "pom.asc"},
		{fmt.Sprintf("/%s-%s.jar.asc", artifact, version), "jar.asc"},
		{fmt.Sprintf("/%s-%s-sources.jar.asc", artifact, version), "sources.jar.asc"},
	}

	allOk := true
	for _, sf := range suffixes {
		fileURL := baseURL + sf.path
		status := checkFile(fileURL)
		if status != "ok" {
			allOk = false
		}
		r.Files = append(r.Files, FileCheck{Name: sf.name, Status: status})
	}

	r.Exists = allOk
	r.Version = version
	if allOk {
		r.BuildTs = "release"
	}

	return r
}

func printReport(reports []ModuleReport, repositoryName string) {
	total := len(reports)
	passed := 0
	failed := 0

	fmt.Println()
	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("  📋 RELATÓRIO DE PUBLICAÇÃO")
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("  Repositório: %s\n", repositoryName)
	fmt.Println(strings.Repeat("=", 60))

	for _, r := range reports {
		status := "✅"
		if !r.Exists || r.Error != "" {
			status = "❌"
			failed++
		} else {
			passed++
		}

		fmt.Printf("\n%s %s\n", status, r.Module.artifact)
		fmt.Printf("   └─ Grupo:    org.demoiselle.signer\n")

		if r.Error != "" {
			fmt.Printf("   └─ Erro:     %s\n", r.Error)
			continue
		}

		fmt.Printf("   └─ Versão:   %s\n", r.Version)
		if r.BuildTs != "" {
			fmt.Printf("   └─ Build:    %s", r.BuildTs)
			if r.BuildNum > 0 {
				fmt.Printf(" (#%d)", r.BuildNum)
			}
			fmt.Println()
		}

		fmt.Println("   └─ Arquivos:")
		for _, f := range r.Files {
			icon := "✅"
			if f.Status != "ok" {
				icon = "❌"
			}
			fmt.Printf("      %s %s", icon, f.Name)
			if f.Status != "ok" {
				fmt.Printf(" (%s)", f.Status)
			}
			fmt.Println()
		}
	}

	fmt.Println()
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("  RESUMO: %d/%d módulos publicados\n", passed, total)
	fmt.Println(strings.Repeat("=", 60))

	if failed > 0 {
		fmt.Printf("\n  Módulos com falha:\n")
		for _, r := range reports {
			if !r.Exists || r.Error != "" {
				fmt.Printf("    ❌ %s", r.Module.artifact)
				if r.Error != "" {
					fmt.Printf(" — %s", r.Error)
				}
				fmt.Println()
			}
		}
	}

	fmt.Println(strings.Repeat("=", 60))
}

func validateModules(wd string, version string, isRelease bool, repositoryBase string, repositoryName string, verbose bool) bool {
	allOk := true
	var reports []ModuleReport

	for _, mod := range modules {
		modPath := filepath.Join(wd, mod.dir)
		if _, err := os.Stat(modPath); os.IsNotExist(err) {
			continue
		}
		pomPath := filepath.Join(modPath, "pom.xml")
		if _, err := os.Stat(pomPath); os.IsNotExist(err) {
			continue
		}

		fmt.Printf("\n📦 Verificando %s...\n", mod.artifact)
		r := verifyModule(mod.artifact, version, isRelease, repositoryBase)
		reports = append(reports, r)
		if !r.Exists || r.Error != "" {
			if verbose {
				fmt.Printf("   ⚠️  %s não encontrado no repositório\n", mod.artifact)
			}
			allOk = false
		} else if verbose {
			fmt.Printf("   ✅ %s publicado com sucesso!\n", mod.artifact)
		}
	}

	printReport(reports, repositoryName)
	return allOk
}

func main() {
	start := time.Now()

	setupJavaEnv()

	wd, err := os.Getwd()
	if err != nil {
		fmt.Printf("❌ Erro ao obter diretório atual: %v\n", err)
		os.Exit(1)
	}

	_, err = os.Stat(filepath.Join(wd, "pom.xml"))
	if err != nil {
		fmt.Printf("❌ Execute o publicador da raiz do projeto (onde está o pom.xml principal)\n")
		os.Exit(1)
	}

	isRelease := false
	validar := false
	validarSerpro := false
	snapshot := false

	for _, arg := range os.Args[1:] {
		switch arg {
		case "-release", "--release":
			isRelease = true
		case "-snapshot", "--snapshot":
			snapshot = true
		case "-validar", "--validar":
			validar = true
		case "-validar-serpro", "--validar-serpro":
			validar = true
			validarSerpro = true
		}
	}

	if !snapshot && !isRelease && !validar {
		fmt.Println("Uso: go run publicador.go [flag]")
		fmt.Println()
		fmt.Println("Flags:")
		fmt.Println("  -snapshot            Publica SNAPSHOT no Sonatype e no Nexus SERPRO")
		fmt.Println("  -release             Publica RELEASE no Maven Central e no Nexus SERPRO")
		fmt.Println("  -validar             Valida a publicação no repositório do Sonatype/Maven Central")
		fmt.Println("  -validar-serpro      Valida a publicação no Nexus SERPRO")
		fmt.Println()
		fmt.Println("Exemplos:")
		fmt.Println("  go run publicador.go -snapshot")
		fmt.Println("  go run publicador.go -release")
		fmt.Println("  go run publicador.go -validar")
		fmt.Println("  go run publicador.go -validar-serpro")
		os.Exit(0)
	}

	if validar {
		version := readVersion(wd)
		if version == "" {
			fmt.Printf("❌ Não foi possível ler a versão do pom.xml raiz\n")
			os.Exit(1)
		}

		repositoryBase := snapshotsBase
		repositoryName := "SNAPSHOTs (central.sonatype.com)"
		if isRelease {
			repositoryBase = centralBase
			repositoryName = "Maven Central (repo1.maven.org)"
		}
		if validarSerpro {
			repositoryBase = serproNexusBase
			repositoryName = "Nexus SERPRO (nexus.aic.serpro.gov.br)"
		}

		fmt.Printf("🔍 Verificando publicação da versão %s (%s)\n", version, repositoryName)
		validateModules(wd, version, isRelease, repositoryBase, repositoryName, false)
		duration := time.Since(start)
		fmt.Printf("\n⏱️  Verificação concluída em %v\n", duration.Truncate(time.Second))
		return
	}

	mode := "SNAPSHOT"
	if isRelease {
		mode = "RELEASE"
	}

	fmt.Printf("🚀 Publicando Demoiselle Signer (%s)\n", mode)
	fmt.Println(strings.Repeat("-", 50))

	baseArgs := []string{"clean", "deploy", "-Dmaven.test.skip=true", "-B",
		"-Dmaven.wagon.http.retryHandler.count=5",
		"-Dmaven.wagon.http.connectionTimeout=600000",
		"-Dmaven.wagon.http.readTimeout=600000",
		"-Dorg.slf4j.simpleLogger.log.org.apache.maven.cli.transfer.Slf4jMavenTransferListener=warn",
	}

	centralArgs := append([]string{}, baseArgs...)
	if isRelease {
		centralArgs = append(centralArgs, "-P", "release", "-pl", "!automacao-importador")
	} else {
		centralArgs = append(centralArgs, "-Dmaven.javadoc.skip=true")
	}

	serproArgs := append([]string{}, baseArgs...)
	serproArgs = append(serproArgs, "-P", "serpro-nexus")
	if isRelease {
		serproArgs = append(serproArgs, "-pl", "!automacao-importador")
	} else {
		serproArgs = append(serproArgs, "-Dmaven.javadoc.skip=true")
	}

	fmt.Println("\n📤 Publicando no Maven Central...")
	centralErr := deployWithRetry(wd, centralArgs, "Maven Central")
	if centralErr != nil {
		fmt.Printf("\n❌ %v\n", centralErr)
	} else {
		fmt.Println("✅ Publicação no Maven Central concluída.")
	}

	fmt.Println("\n📤 Publicando no Nexus SERPRO...")
	serproErr := deployWithRetry(wd, serproArgs, "Nexus SERPRO")
	if serproErr != nil {
		fmt.Printf("\n❌ %v\n", serproErr)
	} else {
		fmt.Println("✅ Publicação no Nexus SERPRO concluída.")
	}

	if centralErr != nil || serproErr != nil {
		fmt.Println("\n❌ Publicação finalizada com falhas.")
		os.Exit(1)
	}

	if !isRelease {
		fmt.Println("\n🔍 Validando publicação no repositório de SNAPSHOTs...")
		time.Sleep(5 * time.Second)

		version := readVersion(wd)
		centralOk := validateModules(wd, version, false, snapshotsBase, "SNAPSHOTs (central.sonatype.com)", true)
		serproOk := validateModules(wd, version, false, serproNexusBase, "Nexus SERPRO (nexus.aic.serpro.gov.br)", true)

		if !centralOk || !serproOk {
			fmt.Println("\n⚠️  Alguns módulos podem não ter sido publicados.")
		}
	}

	duration := time.Since(start)
	fmt.Println("\n" + strings.Repeat("-", 50))
	fmt.Printf("🏁 Publicação %s finalizada em %v\n", mode, duration.Truncate(time.Second))
}
