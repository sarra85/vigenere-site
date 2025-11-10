from flask import Flask, request, render_template, jsonify
from collections import Counter
import logging
import os

# *****************************************************************************
# DÉPENDANCES SUPPLÉMENTAIRES (Si vous avez installé requirements.txt)
# Sinon, retirez les imports et gardez la version simple.
# from flask_limiter import Limiter
# from flask_limiter.util import get_remote_address
# from flask_caching import Cache
# *****************************************************************************

# ===========================================================================
# CONFIGURATION
# ===========================================================================

app = Flask(__name__)
# Utilisez une clé secrète forte en production (lisez-la depuis .env)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key-change-in-production")

MAX_INPUT_CHARS = 300_000
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# *****************************************************************************
# INITIALISATION DES DÉPENDANCES PRO (Décommentez si vous utilisez requirements.txt)
# cache = Cache(app, config={'CACHE_TYPE': 'SimpleCache'})
# limiter = Limiter(
#     get_remote_address,
#     app=app,
#     default_limits=["100 per minute", "10 per second"],
#     storage_uri="memory://",
# )
# *****************************************************************************

# Fréquences (FR pour l'analyse par défaut)
FR_FREQ = {
    'A': 0.07636, 'B': 0.00901, 'C': 0.03260, 'D': 0.03669,
    'E': 0.14715, 'F': 0.01066, 'G': 0.00866, 'H': 0.00735,
    'I': 0.07529, 'J': 0.00545, 'K': 0.00049, 'L': 0.05930,
    'M': 0.02909, 'N': 0.06544, 'O': 0.05260, 'P': 0.03016,
    'Q': 0.01362, 'R': 0.06692, 'S': 0.07948, 'T': 0.07244,
    'U': 0.06311, 'V': 0.01838, 'W': 0.00049, 'X': 0.00427,
    'Y': 0.00257, 'Z': 0.00128
}

# Indice de Coïncidence pour le Français
IC_FR = 0.0778

# ===========================================================================
# UTILITAIRES (Fonctions Vigenère et Analyse)
# ===========================================================================

def normalize_text(text):
    """Convertit le texte en majuscules sans caractères spéciaux."""
    return "".join(c for c in text.upper() if c in ALPHABET)

def normalize_key(key):
    """Normalise la clé (sans caractères spéciaux)."""
    normalized = normalize_text(key)
    if not normalized:
        raise ValueError("La clé ne peut pas être vide ou contenir uniquement des caractères spéciaux.")
    return normalized

def vigenere_process(text, key, mode='encrypt'):
    """Chiffre ou déchiffre un texte avec une clé Vigenère."""
    if not text:
        return "", 0

    key_normalized = normalize_key(key)
    key_len = len(key_normalized)

    output = []
    key_index = 0

    for char in text.upper():
        if char in ALPHABET:
            # Opération mathématique Vigenère
            text_index = ALPHABET.index(char)
            key_char = key_normalized[key_index % key_len]
            key_shift = ALPHABET.index(key_char)

            if mode == 'encrypt':
                new_index = (text_index + key_shift) % 26
            else: # decrypt
                new_index = (text_index - key_shift) % 26

            output.append(ALPHABET[new_index])
            key_index += 1
        else:
            # Conserver les caractères non alphabétiques
            output.append(char)

    # Retirer les sauts de ligne pour les résultats API
    result = "".join(output)

    return result, key_len

# ===========================================================================
# ANALYSE CRYPTOGRAPHIQUE - Fonctions d'analyse Vigenère
# ===========================================================================

def compute_ic(text):
    """Calcule l'Indice de Coïncidence d'un texte."""
    if not text:
        return 0.0

    # Compter les fréquences
    freq = Counter(text)
    n = len(text)
    if n <= 1:
        return 0.0

    # Formule IC: sum(fi*(fi-1)) / (n*(n-1))
    ic = 0.0
    for count in freq.values():
        ic += count * (count - 1)

    ic /= (n * (n - 1))
    return ic

def get_key_length_candidates(ciphertext, max_length=20):
    """Détermine les longueurs de clé candidates en analysant l'IC."""
    candidates = []

    for key_len in range(1, min(max_length + 1, len(ciphertext))):
        # Diviser le texte en groupes de positions séparées par key_len
        groups = ['' for _ in range(key_len)]
        for i, char in enumerate(ciphertext):
            if char in ALPHABET:
                groups[i % key_len] += char

        # Calculer l'IC moyen des groupes
        ic_sum = 0.0
        valid_groups = 0
        for group in groups:
            if len(group) > 1:
                ic_sum += compute_ic(group)
                valid_groups += 1

        if valid_groups > 0:
            avg_ic = ic_sum / valid_groups
            candidates.append((key_len, avg_ic))

    # Trier par IC décroissant (plus proche de IC_FR est mieux)
    candidates.sort(key=lambda x: x[1], reverse=True)
    return candidates

def frequency_analysis(text):
    """Analyse de fréquence pour un texte (Caesar)."""
    if not text:
        return {}

    freq = Counter(text)
    total = sum(freq.values())
    return {char: count / total for char, count in freq.items()}

def find_caesar_shift(cipher_freq):
    """Trouve le décalage Caesar le plus probable."""
    # Lettre la plus fréquente en français
    most_common_fr = 'E'

    # Trouver la lettre la plus fréquente dans le cipher
    cipher_most_common = max(cipher_freq.keys(), key=lambda k: cipher_freq[k])

    # Calculer le décalage
    shift = (ALPHABET.index(cipher_most_common) - ALPHABET.index(most_common_fr)) % 26
    return shift

def crack_single_column(text):
    """Casse une colonne Caesar en utilisant l'analyse de fréquence."""
    if not text:
        return 'A', 0  # Clé par défaut

    freq = frequency_analysis(text)
    shift = find_caesar_shift(freq)
    key_char = ALPHABET[shift]
    return key_char, shift

def crack_vigenere_key(ciphertext, key_length):
    """Reconstitue la clé Vigenère pour une longueur donnée."""
    if key_length <= 0 or not ciphertext:
        return ""

    # Diviser en colonnes
    columns = ['' for _ in range(key_length)]
    for i, char in enumerate(ciphertext):
        if char in ALPHABET:
            columns[i % key_length] += char

    # Casser chaque colonne
    key = []
    for col in columns:
        if col:  # Si la colonne n'est pas vide
            key_char, _ = crack_single_column(col)
            key.append(key_char)
        else:
            key.append('A')  # Défaut

    return ''.join(key)

def analyze_ciphertext(ciphertext, max_key_length=16):
    """Analyse complète d'un texte chiffré Vigenère."""
    normalized_text = normalize_text(ciphertext)

    if len(normalized_text) < 50:
        return "Texte trop court pour une analyse fiable."

    # Étape 1: Calculer l'IC global
    global_ic = compute_ic(normalized_text)

    # Étape 2: Trouver les longueurs de clé candidates
    candidates = get_key_length_candidates(normalized_text, max_key_length)

    if not candidates:
        return "Impossible d'analyser le texte."

    # Prendre les 3 meilleures longueurs
    top_candidates = candidates[:3]

    report = []
    report.append("RAPPORT D'ANALYSE CRYPTOGRAPHIQUE")
    report.append("=" * 50)
    report.append("")
    report.append(f"Longueur du texte analysé: {len(normalized_text)} caractères")
    report.append(".4f")
    report.append(".4f")
    report.append("")
    report.append("CANDIDATS POUR LA LONGUEUR DE CLÉ:")
    report.append("-" * 35)

    best_key = ""
    best_plaintext = ""
    best_score = 0

    for i, (key_len, ic) in enumerate(top_candidates, 1):
        report.append(f"{i}. Longueur {key_len}: IC = {ic:.4f}")

        # Essayer de casser avec cette longueur
        key = crack_vigenere_key(normalized_text, key_len)
        plaintext, _ = vigenere_process(ciphertext, key, 'decrypt')

        # Score basé sur la proximité avec les fréquences françaises
        score = evaluate_plaintext_quality(plaintext)
        report.append(f"   Clé proposée: {key}")
        report.append(".4f")
        report.append("")

        # Garder la meilleure
        if score > best_score:
            best_score = score
            best_key = key
            best_plaintext = plaintext

    report.append("MEILLEURE HYPOTHÈSE:")
    report.append("-" * 20)
    report.append(f"Clé: {best_key}")
    report.append(f"Score: {best_score:.4f}")
    report.append("")
    report.append("TEXTE DÉCHIFFRÉ PROPOSÉ:")
    report.append("-" * 25)
    report.append(best_plaintext[:500] + ("..." if len(best_plaintext) > 500 else ""))

    return "\n".join(report)

def evaluate_plaintext_quality(text):
    """Évalue la qualité d'un texte déchiffré (proximité avec le français)."""
    normalized = normalize_text(text)
    if not normalized:
        return 0.0

    freq = frequency_analysis(normalized)

    # Score basé sur les lettres fréquentes en français
    common_letters = ['E', 'A', 'I', 'S', 'N', 'R', 'T', 'O', 'L', 'U']
    score = 0.0

    for letter in common_letters[:5]:  # Top 5
        if letter in freq:
            score += freq[letter]

    # Bonus pour les digrammes courants
    text_upper = text.upper()
    common_digrams = ['ES', 'LE', 'EN', 'DE', 'RE', 'NT', 'ON', 'TE']
    digram_score = 0

    for digram in common_digrams:
        digram_score += text_upper.count(digram)

    score += digram_score * 0.001  # Petit bonus

    return score

# NOTE: Pour la concision, nous supposons que les fonctions d'analyse sont présentes.

# ===========================================================================
# VUES FRONTEND (HTML)
# ===========================================================================

@app.route("/")
def index(): # <-- CORRECTION : Renommée en 'index'
    """Page d'accueil (chiffrement/déchiffrement)"""
    return render_template("index.html", max_chars=MAX_INPUT_CHARS)

@app.route("/analyse")
def analyse(): # <-- CORRECTION : Renommée en 'analyse'
    """Page d'analyse cryptographique"""
    return render_template("analyse.html", max_chars=MAX_INPUT_CHARS)

# ===========================================================================
# API (JSON)
# ===========================================================================

def api_response(func):
    """Wrapper pour la gestion uniforme des erreurs et de l'API JSON."""
    def wrapper(*args, **kwargs):
        try:
            data = request.get_json()
            if not data:
                return jsonify({"success": False, "error": "Données JSON requises."}), 400

            response_data = func(data, *args, **kwargs)
            return jsonify({"success": True, **response_data}), 200

        except ValueError as e:
            # Erreurs d'entrée (clé invalide, texte trop long)
            return jsonify({"success": False, "error": str(e)}), 400
        except Exception as e:
            logger.exception("Erreur API")
            # Erreurs serveur (problèmes de dépendance, etc.)
            return jsonify({"success": False, "error": "Erreur serveur interne. Veuillez vérifier les logs."}), 500
    # Ajoutez le nom de la fonction enveloppée pour éviter l'AssertionError
    wrapper.__name__ = func.__name__
    return wrapper

# *****************************************************************************
# Limiteur de Taux (Décommentez si vous utilisez requirements.txt)
# @app.route("/api/encrypt", methods=["POST"], endpoint="api_encrypt_ep")
# @limiter.limit("50 per minute")
# @api_response
# *****************************************************************************
@app.route("/api/encrypt", methods=["POST"], endpoint="api_encrypt_ep") # <-- CORRECTION : Ajout de l'endpoint unique
@api_response
def api_encrypt(data):
    """Endpoint pour le chiffrement Vigenère."""
    plaintext = data.get("plaintext", "")
    key = data.get("key", "")
    
    if not plaintext or not key:
        raise ValueError("Texte clair et clé sont requis.")
    if len(plaintext) > MAX_INPUT_CHARS:
        raise ValueError(f"Texte trop long (max {MAX_INPUT_CHARS} caractères).")
    
    ciphertext, key_len = vigenere_process(plaintext, key, 'encrypt')
    
    return {
        "ciphertext": ciphertext,
        "metadata": {"key_length": key_len}
    }

@app.route("/api/decrypt", methods=["POST"], endpoint="api_decrypt_ep") # <-- CORRECTION : Ajout de l'endpoint unique
@api_response
def api_decrypt(data):
    """Endpoint pour le déchiffrement Vigenère."""
    ciphertext = data.get("ciphertext", "")
    key = data.get("key", "")

    if not ciphertext or not key:
        raise ValueError("Texte chiffré et clé sont requis.")
    if len(ciphertext) > MAX_INPUT_CHARS:
        raise ValueError(f"Texte trop long (max {MAX_INPUT_CHARS} caractères).")

    plaintext, key_len = vigenere_process(ciphertext, key, 'decrypt')

    return {
        "plaintext": plaintext,
        "metadata": {"key_length": key_len}
    }

# *****************************************************************************
# Cache et Limiteur de Taux (Décommentez si vous utilisez requirements.txt)
# @app.route("/api/analyze", methods=["POST"], endpoint="api_analyze_ep")
# @limiter.limit("10 per hour") # Analyse lourde, limite plus stricte
# @cache.cached(timeout=3600, make_cache_key=lambda: (request.data, request.args.get('max_length')))
# @api_response
# *****************************************************************************
@app.route("/api/analyze", methods=["POST"], endpoint="api_analyze_ep") # <-- CORRECTION : Ajout de l'endpoint unique
@api_response
def api_analyze(data):
    """Endpoint pour l'analyse cryptographique."""
    ciphertext = data.get("ciphertext", "")
    max_length = data.get("max_key_length", 16)

    # Validation du texte
    normalized_text = normalize_text(ciphertext)
    if len(normalized_text) < 50:
        raise ValueError("Le texte doit contenir au moins 50 lettres pour une analyse pertinente.")

    # Validation de la longueur
    if not isinstance(max_length, int) or max_length < 1 or max_length > 30:
        max_length = 16 # Valeur par défaut si l'entrée est mauvaise

    # Analyse cryptographique complète
    report = analyze_ciphertext(ciphertext, max_length)

    return {
        "report": report
    }

# ===========================================================================
# DÉMARRAGE
# ===========================================================================

@app.errorhandler(404)
def not_found(e):
    """Gestion des erreurs 404 pour l'API et le Frontend."""
    if request.path.startswith('/api/'):
        return jsonify({"success": False, "error": "Endpoint non trouvé"}), 404
    # Optionnel: Créer une page d'erreur 404 (si '404.html' existe)
    return "<h1>Page Non Trouvée (404)</h1>", 404

@app.errorhandler(500)
def server_error(e):
    """Gestion des erreurs 500 pour l'API et le Frontend."""
    if request.path.startswith('/api/'):
        return jsonify({"success": False, "error": "Erreur serveur"}), 500
    # Optionnel: Créer une page d'erreur 500
    return "<h1>Erreur Serveur Interne (500)</h1>", 500

if __name__ == "__main__":
    # Démarre en mode développement (pour un usage en production, utilisez gunicorn)
    app.run(debug=True, port=8000)
