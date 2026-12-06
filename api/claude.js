// BOUA AI — fonction Vercel qui appelle Claude
// Emplacement dans le projet : api/claude.js  (à côté de index.html)
// La clé est lue depuis la variable Vercel ANTHROPIC_API_KEY (jamais dans le HTML).

const MODELE_DISCUSSION = "claude-haiku-5-5";  // rapide, pas cher
const MODELE_CODE = "claude-sonnet-5-5";       // pour générer sites / applications

// Mots qui déclenchent le mode "code" (Sonnet)
const MOTS_CODE = /\b(site|application|app|code|html|css|javascript|kotlin|page web|landing|pwa)\b/i;

// Seuls ces sites peuvent utiliser la fonction (protège tes crédits)
const ORIGINES_AUTORISEES = [
  "https://boua-ia.vercel.app",
  "http://localhost:3000"
];

module.exports = async (req, res) => {
  const origine = req.headers.origin || "";
  if (ORIGINES_AUTORISEES.includes(origine)) {
    res.setHeader("Access-Control-Allow-Origin", origine);
  }
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "Méthode non autorisée" });
  if (origine && !ORIGINES_AUTORISEES.includes(origine)) {
    return res.status(403).json({ error: "Origine non autorisée" });
  }

  const cle = process.env.ANTHROPIC_API_KEY;
  if (!cle) return res.status(500).json({ error: "Clé ANTHROPIC_API_KEY absente sur Vercel" });

  // historique attendu : [{ role: "user" | "assistant", content: "..." }, ...]
  let { messages, mode } = req.body || {};
  if (!Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ error: "Aucun message reçu" });
  }

  // Ne garder que les 10 derniers messages (économise les crédits)
  messages = messages
    .slice(-10)
    .filter(m => m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
    .map(m => ({ role: m.role, content: m.content.slice(0, 20000) }));

  // Le premier message envoyé à Claude doit venir de l'utilisateur
  while (messages.length && messages[0].role !== "user") messages.shift();
  if (!messages.length) return res.status(400).json({ error: "Historique invalide" });

  // Choix du modèle : bouton de l'interface ("code" / "discussion") ou détection automatique
  const derniereQuestion = messages[messages.length - 1].content;
  const modeCode = mode === "code" || (mode !== "discussion" && MOTS_CODE.test(derniereQuestion));

  const model = modeCode ? MODELE_CODE : MODELE_DISCUSSION;
  const max_tokens = modeCode ? 16000 : 1000;

  const system = modeCode
    ? "Tu es BOUA AI, un assistant expert en développement web et mobile. " +
      "Quand on te demande un site ou une application web, réponds avec UN SEUL fichier HTML complet " +
      "(HTML, CSS et JavaScript dans le même fichier), prêt à être déployé, dans un bloc ```html. " +
      "Réponds en français."
    : "Tu es BOUA AI, un assistant utile, clair et précis. Réponds en français, sauf si on te parle dans une autre langue.";

  try {
    const reponse = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "x-api-key": cle,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json"
      },
      body: JSON.stringify({ model, max_tokens, system, messages })
    });

    const data = await reponse.json();

    if (!reponse.ok) {
      const message = (data && data.error && data.error.message) || "Erreur de l'API Claude";
      return res.status(reponse.status).json({ error: message });
    }

    const texte = (data.content || [])
      .filter(bloc => bloc.type === "text")
      .map(bloc => bloc.text)
      .join("\n");

    return res.status(200).json({
      reponse: texte,
      modele: model,
      coupe: data.stop_reason === "max_tokens"   // true si la réponse a été coupée
    });
  } catch (e) {
    return res.status(500).json({ error: "Impossible de joindre Claude : " + e.message });
  }
};

