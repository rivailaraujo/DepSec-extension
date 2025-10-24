// Detecta nome e versão do pacote pela URL
function detectPackageFromUrl() {
    const url = window.location.href;
    const regex = /npmjs\.com\/package\/([^\/]+)/;
    const match = url.match(regex);
    if (!match) return null;

    const name = match[1];

    // Tenta encontrar a div que contém a versão
    const versionEl = document.querySelector("span._76473bea.f6.dib.ph0.pv2.mb2-ns.black-80.nowrap.f5.fw4.lh-copy");

    // Se encontrou, retorna nome + versão limpa
    if (versionEl) {
        const versionText = versionEl.textContent.trim();
        // Remove possíveis prefixos como "Version:" ou "v"
        const cleaned = versionText.replace(/[^0-9.]/g, "");
        return { name, version: cleaned || "unknown" };
    }

    // Caso ainda não tenha renderizado, tenta de novo em breve
    setTimeout(() => {
        const retry = detectPackageFromUrl();
        if (retry) {
            fetchVulnerabilities(retry.name, retry.version);
        }
    }, 500);

    // Retorna null por enquanto
    return null;
}

// Função para mapear CVSS score para cor
function getSeverityColor(score) {
    if (score >= 9) return "#ffb9b4"; // crítico
    if (score >= 7) return "#ffd699"; // alto
    if (score >= 4) return "#ffeebd"; // moderado
    return "#f0ffdf";                 // baixo
}

// Busca vulnerabilidades no backend
async function fetchVulnerabilities(name, version) {
    const statusEl = document.getElementById("depsec-status");
    if (!statusEl) return;

    statusEl.textContent = `Analisando ${name}@${version}...`;

    try {
        const res = await fetch(`http://localhost:8080/api/scanner?packageName=${name}&version=${version}`);
        if (!res.ok) throw new Error("Falha na requisição");
        const data = await res.json();

        renderResults(data);
        statusEl.textContent = "✅ Análise concluída!";
    } catch (err) {
        statusEl.textContent = `Erro: ${err.message}`;
    }
}

// Renderiza as vulnerabilidades
function renderResults(data) {
    const resultsEl = document.getElementById("depsec-results");
    if (!resultsEl) return;

    resultsEl.innerHTML = ""; // limpa resultados antigos

    // Título com packageName
    const packageName = data.packageName || "Desconhecido";
    const titleEl = document.createElement("h4");
    titleEl.textContent = `Pacote: ${packageName}`;
    titleEl.style.marginBottom = "12px";
    resultsEl.appendChild(titleEl);

    const vulnerabilities = data.vulnerabilities || [];
    if (vulnerabilities.length === 0) {
        resultsEl.innerHTML += "✅ Nenhuma vulnerabilidade encontrada.";
        return;
    }

    vulnerabilities.forEach(v => {
        const vulnDiv = document.createElement("div");
        vulnDiv.style.border = "1px solid #ccc";
        vulnDiv.style.background = getSeverityColor(v.cvssScore);
        vulnDiv.style.padding = "10px";
        vulnDiv.style.marginBottom = "10px";
        vulnDiv.style.borderRadius = "6px";
        vulnDiv.style.lineHeight = "1.4";
        vulnDiv.style.color = (v.cvssScore >= 4) ? "#000" : "#fff"; // contraste texto

        // Título e CVSS
        const title = document.createElement("h5");
        title.textContent = `${v.displayName} - CVSS: ${v.cvssScore}`;
        title.style.margin = "0 0 6px 0";
        vulnDiv.appendChild(title);


        // Descrição
        const desc = document.createElement("p");
        desc.textContent = v.description;
        desc.style.margin = "0 0 6px 0";
        vulnDiv.appendChild(desc);

        // Link principal
        if (v.reference) {
            const link = document.createElement("a");
            link.href = v.reference;
            link.target = "_blank";
            link.textContent = "Referência principal";
            link.style.display = "inline-block";
            link.style.marginBottom = "4px";
            vulnDiv.appendChild(link);
        }

        // Links externos
        if (v.externalReferences && v.externalReferences.length) {
            const extLinks = document.createElement("p");
            extLinks.innerHTML = "Outros links: " + v.externalReferences.map(url => `<a href="${url}" target="_blank">${url}</a>`).join(", ");
            vulnDiv.appendChild(extLinks);
        }

        resultsEl.appendChild(vulnDiv);
    });
}

// Insere o painel no topo da página
function insertPanel() {
    const topDiv = document.getElementById("top");
    if (!topDiv || document.getElementById("depsec-panel")) return;

    const panel = document.createElement("div");
    panel.id = "depsec-panel";
    panel.style.background = "#f9f9f9";
    panel.style.padding = "16px";
    panel.style.border = "1px solid #ddd";
    panel.style.borderRadius = "8px";
    panel.style.marginBottom = "16px";
    panel.style.fontFamily = "Arial, sans-serif";
    panel.style.fontSize = "14px";
    panel.style.color = "#333";
    panel.style.boxShadow = "0 2px 6px rgba(0,0,0,0.1)";
    panel.style.lineHeight = "1.5";
    panel.style.maxHeight = "500px";
    panel.style.overflowY = "auto";

    panel.innerHTML = `
        <h3 style="margin:0 0 12px 0;">🔍 DepSec Scanner</h3>
        <p id="depsec-status">Detectando pacote...</p>
        <div id="depsec-results"></div>
    `;

    topDiv.prepend(panel);

    const pkg = detectPackageFromUrl();
    if (pkg) {
        fetchVulnerabilities(pkg.name, pkg.version);
    } else {
        const statusEl = document.getElementById("depsec-status");
        if (statusEl) statusEl.textContent = "Pacote não detectado automaticamente.";
    }
}

// MutationObserver para esperar React renderizar a div #top
const observer = new MutationObserver((mutations, obs) => {
    const topDiv = document.getElementById("top");
    if (topDiv) {
        insertPanel();
        obs.disconnect();
    }
});

observer.observe(document.body, { childList: true, subtree: true });
insertPanel();
