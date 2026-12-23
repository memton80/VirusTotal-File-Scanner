// === Pixels - Le gardien et les icônes ===
// Chaque dessin est une grille de texte, un caractère par pixel :
//   K encre   F blanc   P ombre   A orange   . transparent
// Pour modifier un dessin, il suffit de modifier sa grille.

const VTPixels = {
  // Six lignes de visage, posées dans le corps du gardien
  VISAGES: {
    ok: [
      'FFFFFFFFFFFF',
      'FFKKFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFFFFFFFFFFF',
      'FFKFFFFFFKFF',
      'FFFKKKKKKFFF'],
    danger: [
      'FKKFFFFFFKKF',
      'FFKKFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFFFFFFFFFFF',
      'FFFFKKKKFFFF',
      'FFFFKKKKFFFF'],
    suspect: [
      'FFKKFFFFFFFF',
      'FFFFFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFFFFFFFFFFF',
      'FFFFKKKKKFFF'],
    echec: [
      'FFFFFFFFFFFF',
      'FFKKFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFFFFFFFFFFF',
      'FFFKKFFKKFFF',
      'FFKFFKKFFKFF'],
    scan: [
      'FFFFFFFFFFFF',
      'FFFFKKFFFKKF',
      'FFFFKKFFFKKF',
      'FFFFFFFFFFFF',
      'FFFFFFFFFFFF',
      'FFFFFKKKKFFF'],
    pause: [
      'FFFFFFFFFFFF',
      'FFFFFFFFFFFF',
      'FKKKFFFFKKKF',
      'FFFFFFFFFFFF',
      'FFFFFFFFFFFF',
      'FFFFFKKFFFFF'],
    cle: [
      'FFFFFFFFFFFF',
      'FFKKFFFFKKFF',
      'FFKKFFFFKKFF',
      'FFFFFFFFFFFF',
      'FFFKKKKKKFFF',
      'FFKFFFFFFKFF']
  },

  ICONES: {
    danger: [
      '.KKKKKKK.',
      'KKKKKKKKK',
      'K..KKK..K',
      'K..KKK..K',
      'KKKK.KKKK',
      '.KKKKKKK.',
      '.K.K.K.K.',
      '.K.K.K.K.',
      '.........'],
    suspect: [
      '....K....',
      '...KKK...',
      '...K.K...',
      '..KK.KK..',
      '..KK.KK..',
      '.KKKKKKK.',
      '.KKK.KKK.',
      'KKKKKKKKK',
      '.........'],
    ok: [
      '.........',
      '........K',
      '.......KK',
      'K.....KK.',
      'KK...KK..',
      '.KK.KK...',
      '..KKK....',
      '...K.....',
      '.........'],
    non_envoye: [
      '..KKKKK..',
      '..K...K..',
      '..K...K..',
      'KKKKKKKKK',
      'KKKK.KKKK',
      'KKKK.KKKK',
      'KKKKKKKKK',
      'KKKKKKKKK',
      '.........'],
    non_verifie: [
      '..KKKKK..',
      '.KK...KK.',
      '......KK.',
      '.....KK..',
      '....KK...',
      '....KK...',
      '.........',
      '....KK...',
      '....KK...'],
    pause: [
      '.........',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.KKK.KKK.',
      '.........'],
    lecture: [
      '.KK......',
      '.KKKK....',
      '.KKKKKK..',
      '.KKKKKKK.',
      '.KKKKKKKK',
      '.KKKKKKK.',
      '.KKKKKK..',
      '.KKKK....',
      '.KK......'],
    options: [
      '....KKK....',
      '.KK.KKK.KK.',
      '.KKKKKKKKK.',
      '..KKK.KKK..',
      'KKKK...KKKK',
      'KKK.....KKK',
      'KKKK...KKKK',
      '..KKK.KKK..',
      '.KKKKKKKKK.',
      '.KK.KKK.KK.',
      '....KKK....']
  },

  // La tête seule sert d'icône à l'extension : 16 × 16, donc nette à 16, 32, 48 et 128 px
  grilleTete(humeur) {
    return [
      '.......KK.......',
      '.KKKKKKAAKKKKKK.',
      'KAAAAAAAAAAAAAAK',
      'KAAAAAAAAAAAAAAK',
      ...this.VISAGES[humeur].map(ligne => `K${ligne}PPK`),
      'KFFFFFFFFFFFFPPK',
      '.KFFFFFFFFFFPPK.',
      '..KFFFFFFFFPPK..',
      '...KFFFFFFPPK...',
      '....KFFFFPPK....',
      '.....KKKKKK.....'
    ];
  },

  grilleGardien(humeur) {
    return [
      ...this.grilleTete(humeur),
      '.....KK..KK.....',
      '.....KK..KK.....',
      '....KKK..KKK....'
    ];
  },

  // Tracé SVG de tous les pixels d'une couleur, regroupés par lignes
  trace(grille, couleur) {
    let d = '';
    grille.forEach((ligne, y) => {
      for (const m of ligne.matchAll(new RegExp(`${couleur}+`, 'g'))) {
        d += `M${m.index} ${y}h${m[0].length}v1h-${m[0].length}z`;
      }
    });
    return d;
  },

  _dessiner(grille, echelle, couleurs) {
    const NS = 'http://www.w3.org/2000/svg';
    const [largeur, hauteur] = [grille[0].length, grille.length];
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', `0 0 ${largeur} ${hauteur}`);
    svg.setAttribute('width', largeur * echelle);
    svg.setAttribute('height', hauteur * echelle);
    svg.setAttribute('shape-rendering', 'crispEdges');
    // Toujours décoratif : le texte voisin ou le nom du bouton dit la même chose
    svg.setAttribute('aria-hidden', 'true');
    for (const [couleur, valeur] of Object.entries(couleurs)) {
      const chemin = document.createElementNS(NS, 'path');
      chemin.setAttribute('d', this.trace(grille, couleur));
      chemin.setAttribute('fill', valeur);
      svg.appendChild(chemin);
    }
    return svg;
  },

  icone(nom, echelle = 2) {
    return this._dessiner(this.ICONES[nom], echelle, { K: 'currentColor' });
  },

  COULEURS: { F: '#ffffff', P: '#ffc48a', A: '#ff7a00', K: '#2b1704' },

  gardien(humeur, echelle = 8) {
    return this._dessiner(this.grilleGardien(humeur), echelle, this.COULEURS);
  }
};

// Export pour les tests
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { VTPixels };
}
