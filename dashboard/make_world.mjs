import { readFileSync, writeFileSync } from 'fs';
import { feature, mesh } from 'topojson-client';
import { geoNaturalEarth1, geoPath } from 'd3-geo';

const w = JSON.parse(readFileSync('node_modules/world-atlas/countries-50m.json'));

const land = {
    type: 'FeatureCollection',
    features: feature(w, w.objects.countries).features.filter(d => d.properties.name !== 'Antarctica')
};

const proj = geoNaturalEarth1().fitExtent([[4, 4], [956, 476]], land);
const path = geoPath(proj).digits(2);

writeFileSync('world.js', 'window.WORLD=' + JSON.stringify({
    land: path(land),
    bord: path(mesh(w, w.objects.countries, (a, b) => a !== b)),
    k: proj.scale(),
    tx: proj.translate()[0],
    ty: proj.translate()[1]
}) + ';\n');

console.log('world.js written');
