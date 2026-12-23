// === Filtre - Repère les fichiers personnels d'après leur nom ===
// Un fichier envoyé à VirusTotal devient public. Ce filtre retient ceux dont
// le nom évoque un document personnel. Il compare des mots entiers : « id »
// reconnaît « id_recto.jpg », pas « video.mp4 ».

const VTFiltre = (() => {
  const liste = texte => texte.trim().split(/\s+/);

  // Un programme n'est pas un document personnel, et « facture.pdf.exe » est
  // un piège classique : on l'analyse toujours, quel que soit son nom.
  const PROGRAMMES = new Set(liste(`
    exe msi msix appx bat cmd com scr pif ps1 vbs vbe js jse wsf hta jar apk
    xapk dmg pkg deb rpm appimage sh run xpi crx dll`));

  // Coffres de mots de passe, clés privées, configurations avec secrets
  const EXTENSIONS_SECRETES = new Set(liste(`
    kdbx kdb p12 pfx pem key ppk jks keystore ovpn env wallet 1pux`));

  // Archives, images disque, sons, vidéos, dessins et polices : seuls les mots
  // francs comptent, « card-game.zip » n'est pas une carte bancaire.
  const SANS_MOTS_AMBIGUS = new Set(liste(`
    zip rar 7z tar gz tgz bz2 xz zst cab iso img bin vhd vhdx
    mp3 wav flac ogg m4a aac opus mp4 mkv avi mov webm wmv m4v srt
    svg ico cur ttf otf woff woff2 css`));

  // Une entrée par ligne. « * » accepte toute fin de mot. Un pluriel en s ou x
  // est toujours accepté. Une entrée de plusieurs mots les cherche à la suite,
  // sans tenir compte des petits mots (« carte d'identité »).
  const FRANCS = `
    passport* passeport* pasaporte* passaport* reisepass* paszport* паспорт*
    ssn cni cpf pesel снилс инн iban rib dgi dgfip urssaf cpam ameli
    idcard creditcard identifiant
    bancair* bancari* bankowy bankowe банковск*
    kontoauszug* wyciag* выписк* счет счета
    invoice facture rechnung rechnungen factura fattura fatture fatura faktur*
    quittance loyer bail mietvertrag* alquiler umowa договор*
    paie paye salaire salary payslip paystub payroll gehalt* lohnabrechnung*
    lohnsteuer* nomina stipendio holerite contracheque wynagrodzeni* зарплат*
    impot imposition imposto fiscal* hacienda steuererklarung* steuerbescheid*
    steuernummer* налог*
    assurance insurance mutuelle versicherung* krankenkasse* sozialversicherung* полис
    ausweis* personalausweis* fuhrerschein* permis водительск*
    medical* medecin medico medica ordonnance prescription vaccin* krankschreibung*
    arztbrief* befund* referto recepta медицинск*
    geburtsurkunde* свидетельств* testament notaire zaswiadczeni* справка справки
    arbeitsvertrag* lebenslauf* curriculum трудов*
    prive privee private privat privato privata privado privada prywatn*
    personal personnel personnelle perso личн*
    confidential* confidentiel* confidencial* confidenzial* vertraulich* riservat* poufn* конфиденциальн*
    secret secrete geheim* секретн*`;

  const FRANCS_COMPOSES = `
    carte identite | carte sejour | carte vitale | carte grise | carte credit
    titre sejour | piece identite | livret famille | acte naissance | acte mariage
    contrat travail | fiche paye | releve compte | releve identite | bilan sanguin
    analyse sang | prise sang | mot passe
    id card | identity card | credit card | debit card | bank card | health card
    social security | driver license | driver licence | driving license | driving licence
    bank statement | birth certificate | marriage certificate | residence permit | tax return
    tarjeta credito | tarjeta debito | receta medica | certificado nacimiento
    permiso conducir | carnet conducir | seguridad social
    carta identita | patente guida | busta paga | buste paga | estratto conto
    tessera sanitaria | certificato nascita | carta credito
    bilhete identidade | cartao cidadao | cartao credito | recibo vencimento
    carta conducao | carteira motorista | certidao nascimento
    dowod osobisty | prawo jazdy | akt urodzenia`;

  const AMBIGUS = `
    id cb cv mdp dni identity identite identita identitat identidad identidade
    card account compte bank banque banco banca bankowa банк* credit
    health sante salute salud saude hospital hopital irm mri radiolog* diagnos*
    password passwort* contrasena senha haslo пароль пароли
    tax taxe taxes steuer podatek podatk* declar* dichiarazion*
    releve contrat contract contrato contratto patente dowod* recept rezept рецепт`;

  const PETITS_MOTS = new Set(liste('d de du des l la le les of the di da do del della dell'));

  function normaliser(texte) {
    return texte.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
      .replace(/ł/g, 'l').replace(/ß/g, 'ss').replace(/œ/g, 'oe').replace(/æ/g, 'ae');
  }

  function preparer(texte) {
    const mots = { exacts: new Set(), debuts: [] };
    for (const mot of liste(texte)) {
      if (mot.endsWith('*')) mots.debuts.push(normaliser(mot.slice(0, -1)));
      else mots.exacts.add(normaliser(mot));
    }
    return mots;
  }

  const francs = preparer(FRANCS);
  const ambigus = preparer(AMBIGUS);
  const composes = FRANCS_COMPOSES.split(/[|\n]/).map(ligne => ligne.trim())
    .filter(Boolean).map(ligne => ligne.split(' ').map(normaliser));

  const pareil = (mot, attendu) =>
    mot === attendu || (attendu.length > 3 && (mot === attendu + 's' || mot === attendu + 'x'));

  function contient(mots, mot) {
    if (mots.exacts.has(mot)) return true;
    if (mot.length > 4 && /[sx]$/.test(mot) && mots.exacts.has(mot.slice(0, -1))) return true;
    return mots.debuts.some(debut => mot.startsWith(debut));
  }

  // Découpe en suites de lettres, avec leur position et ce qui les touche.
  // `casse` coupe aussi « CarteIdentite » et « RIBSophie ».
  function decouper(nom, casse) {
    const morceaux = [];
    for (const m of nom.matchAll(/[\p{L}\p{M}]+/gu)) {
      const fin = m.index + m[0].length;
      let debut = m.index;
      if (casse) {
        const maj = i => /\p{Lu}/u.test(nom[i] || '');
        const min = i => /\p{Ll}/u.test(nom[i] || '');
        for (let i = debut + 1; i < fin; i++) {
          if (maj(i) && (min(i - 1) || (maj(i - 1) && min(i + 1)))) {
            morceaux.push({ debut, fin: i });
            debut = i;
          }
        }
      }
      morceaux.push({ debut, fin });
    }
    return morceaux.map(x => ({ ...x, mot: normaliser(nom.slice(x.debut, x.fin)) }));
  }

  // « id1.png », « ID2026.pdf » : oui. « cb750 » (une moto), « id3v2 » : non.
  function chiffresPlausibles(nom, fin) {
    const chiffres = /^\d*/.exec(nom.slice(fin, fin + 6))[0];
    if (!chiffres) return true;
    const suite = nom[fin + chiffres.length] || '';
    return /^(\d{1,2}|(19|20)\d\d)$/.test(chiffres) && !/\p{L}/u.test(suite);
  }

  function chercher(nom, morceaux, avecAmbigus) {
    for (const { mot, debut, fin } of morceaux) {
      if (contient(francs, mot)) return nom.slice(debut, fin);
    }
    const utiles = morceaux.filter(x => !PETITS_MOTS.has(x.mot));
    for (let i = 0; i < utiles.length; i++) {
      for (const mots of composes) {
        if (mots.every((mot, j) => utiles[i + j] && pareil(utiles[i + j].mot, mot))) {
          return nom.slice(utiles[i].debut, utiles[i + mots.length - 1].fin);
        }
      }
    }
    if (!avecAmbigus) return null;
    for (const { mot, debut, fin } of morceaux) {
      if (contient(ambigus, mot) && (mot.length > 2 || chiffresPlausibles(nom, fin))) {
        return nom.slice(debut, fin);
      }
    }
    return null;
  }

  // Renvoie le mot (ou l'extension) reconnu, tel qu'écrit dans le nom, ou null.
  function motSensible(nomBrut) {
    if (typeof nomBrut !== 'string' || !nomBrut) return null;
    const nom = nomBrut.normalize('NFC');
    const point = nom.lastIndexOf('.');
    const extension = point < 0 ? '' : nom.slice(point + 1).toLowerCase();

    if (PROGRAMMES.has(extension)) return null;
    if (EXTENSIONS_SECRETES.has(extension)) return '.' + extension;
    if (/^\.env\./i.test(nom)) return '.env';

    // Une extension avec un chiffre (« .cb7 », « .mp4 ») n'est pas un mot
    const texte = /\d/.test(extension) ? nom.slice(0, point) : nom;
    const avecAmbigus = !SANS_MOTS_AMBIGUS.has(extension);
    return chercher(texte, decouper(texte, true), avecAmbigus) ||
      chercher(texte, decouper(texte, false), avecAmbigus);
  }

  return { motSensible };
})();

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { VTFiltre };
}
