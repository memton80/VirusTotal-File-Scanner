const test = require('node:test');
const assert = require('node:assert/strict');
const { VTPixels } = require('../pixels.js');

const taille = grille => [grille[0].length, grille.length];
const rectangulaire = grille => grille.every(l => l.length === grille[0].length && /^[KFPA.]+$/.test(l));

test('le gardien fait 16 × 19, sa tête 16 × 16, dans toutes ses humeurs', () => {
  const humeurs = ['ok', 'danger', 'suspect', 'echec', 'scan', 'pause', 'cle'];
  assert.deepEqual(Object.keys(VTPixels.VISAGES).sort(), [...humeurs].sort());
  for (const h of humeurs) {
    assert.deepEqual(taille(VTPixels.grilleGardien(h)), [16, 19]);
    assert.deepEqual(taille(VTPixels.grilleTete(h)), [16, 16]);
    assert.ok(rectangulaire(VTPixels.grilleGardien(h)));
  }
  assert.equal(new Set(humeurs.map(h => VTPixels.grilleGardien(h).join())).size, 7);
});

test('les icônes font 9 × 9, l\'engrenage 11 × 11', () => {
  for (const [nom, grille] of Object.entries(VTPixels.ICONES)) {
    assert.deepEqual(taille(grille), nom === 'options' ? [11, 11] : [9, 9], nom);
    assert.ok(rectangulaire(grille), nom);
  }
});

test('le tracé regroupe les pixels voisins et couvre la grille', () => {
  assert.equal(VTPixels.trace(['KK.K', '....', '.KKK'], 'K'), 'M0 0h2v1h-2zM3 0h1v1h-1zM1 2h3v1h-3z');
});
