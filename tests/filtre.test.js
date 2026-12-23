const test = require('node:test');
const assert = require('node:assert/strict');
const { VTFiltre } = require('../filtre.js');

const PASSENT = [
  // Le bug d'origine : « id », « rib », « cb », « tax » trouvés au milieu d'un mot
  'video-tuto.mp4', 'android-studio.exe', 'guide.pdf', 'nvidia-driver.exe', 'Hybride.pdf',
  'scribe.pdf', 'taxi.png', 'comics.cbz', 'album.cb7', 'cb750-manual.pdf', 'CVE-2026-1234.pdf',
  'eclipse-ide.pdf', 'Steuerung.pdf', 'candidature.png', 'description.txt', 'discard.txt', 'confidence-interval.pdf', 'brad-pit.jpg', 'reception.pdf', 'secretary.docx',
  // Un programme n'est jamais un document personnel, même s'il en prend le nom
  'facture.pdf.exe', 'invoice_2026.js', 'Impots-setup.msi', 'personal-edition.dmg', 'bank.apk',
  // Mots ambigus dans autre chose qu'un document
  'id3-tag-editor.zip', 'card-game.zip', 'end-credits.mp4', 'account-icon.svg', 'health-bar.zip',
  'LICENSE.txt', 'license-manager.zip',
  // Rien à analyser
  '', undefined, null, 42
];

const BLOQUES = [
  'releve_bancaire_novembre.pdf', 'carte-identite.jpg', "Carte d'identité.pdf", 'Carte d’identité.pdf',
  'CarteIdentite.png', 'RIB_2026.pdf', 'RIB2026.pdf', 'RIBSophie.pdf', 'facture 12.pdf', 'FACTURE.PDF',
  'passport.png', 'passeports-famille.pdf', 'declaration_2026.pdf', 'ID_front.jpg', 'id1.png', 'ID2026.pdf',
  'my-id.png', 'IDcard.jpg', 'private.zip', 'mes-factures.zip', 'confidentiel.docx', 'bulletin de salaire.pdf',
  'fiche_de_paie_mars.pdf', 'avis-imposition-2025.pdf', 'ordonnance.pdf', 'permis_conduire.jpg',
  'driver license.jpg', 'bank statement.pdf', 'tax-return-2025.pdf', 'medical-records.zip', 'passwords.txt',
  // Secrets, reconnus à leur extension
  'coffre.kdbx', '.env', 'serveur.pem', 'client.ovpn',
  // Les autres langues de l'interface
  'Kontoauszug_Mai.pdf', 'Personalausweis.jpg', 'Gehaltsabrechnung.pdf', 'Führerschein.jpg', 'Rechnung-12.pdf',
  'nómina-enero.pdf', 'pasaporte.jpg', 'tarjeta de crédito.jpg', 'busta paga.pdf', "carta d'identità.jpg",
  'fatture.zip', 'cartão de cidadão.pdf', 'extrato bancário.pdf', 'dowód osobisty.jpg', 'wyciąg-05.pdf',
  'паспорт.jpg', 'счёт.pdf', 'Договор аренды.docx', 'выписка_банк.pdf'
];

for (const nom of PASSENT) {
  test(`laisse passer ${JSON.stringify(nom)}`, () => assert.equal(VTFiltre.motSensible(nom), null));
}
for (const nom of BLOQUES) {
  test(`bloque ${nom}`, () => assert.equal(typeof VTFiltre.motSensible(nom), 'string'));
}

test('les accents composés et décomposés donnent le même résultat', () => {
  for (const nom of ['santé.pdf', 'relevé_de_compte.pdf', 'счёт.pdf']) {
    assert.equal(VTFiltre.motSensible(nom.normalize('NFC')), VTFiltre.motSensible(nom.normalize('NFD')));
    assert.notEqual(VTFiltre.motSensible(nom.normalize('NFD')), null);
  }
});

test('renvoie le mot reconnu tel qu\'il est écrit dans le nom', () => {
  assert.equal(VTFiltre.motSensible('releve_Bancaire_nov.pdf'), 'Bancaire');
  assert.equal(VTFiltre.motSensible("Carte d'identité.pdf"), "Carte d'identité");
  assert.equal(VTFiltre.motSensible('coffre.kdbx'), '.kdbx');
});

test('un nom très long est traité vite', () => {
  const debut = Date.now();
  VTFiltre.motSensible('a-'.repeat(20000) + '.pdf');
  VTFiltre.motSensible('A'.repeat(40000) + '.pdf');
  assert.ok(Date.now() - debut < 500);
});
