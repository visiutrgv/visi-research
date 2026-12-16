// The intel query language, ES5, no DOM (intel.js block C is the UI):
//   table [where field op value {and ...}] [sort field [asc|desc]] [take N]
// ops: = != ~ > >= < <= has. Fields come from prototype-free whitelists.
(function (root) {
  'use strict';

  var MAX_LENGTH = 500;
  var MAX_CONDS = 8;
  var MAX_TAKE = 500;
  var DEFAULT_TAKE = 100;
  var has = Object.prototype.hasOwnProperty;

  function own(obj, key) { return has.call(obj, key) ? obj[key] : undefined; }


  function arr(v) { return Array.isArray(v) ? v : []; }
  function firsts(pairs) { return arr(pairs).map(function (p) { return Array.isArray(p) ? String(p[0]) : String(p); }); }
  // { fields, rows: [[...]], lookups? } (techniques.json, kev.json) as objects. A field
  // with a lookup list holds an index into it, or a list of indexes (kev.json's CWEs).
  function pick(names) {
    return function (v) { return typeof v === 'number' && has.call(names, v) ? String(names[v]) : null; };
  }
  function records(data) {
    if (Array.isArray(data)) return data;
    if (!data || !Array.isArray(data.fields) || !Array.isArray(data.rows)) return [];
    var lookups = data.lookups && typeof data.lookups === 'object' ? data.lookups : {};
    var names = data.fields.map(function (f) { var l = own(lookups, f); return Array.isArray(l) ? l : null; });
    return data.rows.map(function (row) {
      var o = Object.create(null);
      for (var i = 0; i < data.fields.length; i++) {
        var v = Array.isArray(row) ? row[i] : undefined;
        o[data.fields[i]] = names[i] ? (Array.isArray(v) ? v.map(pick(names[i])).filter(function (x) { return x !== null; }) : pick(names[i])(v)) : v;
      }
      return o;
    });
  }

  // Field "type key": type s text, n number, b yes/no, l list; "#k" is list k's
  // length, "@k" the names in k's [name, count] pairs.
  function getter(how) {
    if (typeof how === 'function') return how;
    if (how.charAt(0) === '#') return function (r) { return arr(r[how.slice(1)]).length; };
    if (how.charAt(0) === '@') return function (r) { return firsts(r[how.slice(1)]); };
    return function (r) { return r[how]; };
  }

  function table(file, rows, columns, spec) {
    var fields = Object.create(null);
    var names = Object.keys(spec);
    for (var i = 0; i < names.length; i++) {
      var f = spec[names[i]];
      var t = typeof f === 'string' ? f.split(' ') : f;
      fields[names[i]] = [t[0], getter(t[1])];
    }
    return { file: file, rows: rows, fields: fields, columns: columns.split(' '), names: names };
  }

  var TABLES = Object.create(null);

  TABLES.actors = table('actors', function (d) { return arr(d.actors); }, 'id name origin visi attack techniques countries reports', {
    id: 's i', name: 's n', alias: 'l a', origin: 's o',
    visi: ['b', function (r) { return r.v === 1; }],
    attack: 's g', techniques: 'n #t', technique: 'l t', countries: 'n #c', country: 'l @c', sectors: 'n #s', sector: 'l @s', reports: 'n r'
  });
  TABLES.techniques = table('techniques', function (d) { return records(d.techniques); }, 'id name tactic parent groups detections', {
    id: 's i', name: 's n', tactic: 'l k', parent: 's p',
    sub: ['b', function (r) { return r.p !== null && r.p !== undefined; }],
    groups: 'n g', detections: 'n d'
  });
  TABLES.countries = table('targets', function (d) { return arr(d.targets && d.targets.countries); }, 'iso2 name reports actors malware origin_actors', {
    iso2: 's i', name: 's n', reports: 'n r', actors: 'n #a', actor: 'l @a', malware: 'n #m', origin_actors: 'n o'
  });
  TABLES.sectors = table('targets', function (d) { return arr(d.targets && d.targets.sectors); }, 'name reports actors malware', {
    name: 's n', reports: 'n r', actors: 'n #a', actor: 'l @a', malware: 'n #m'
  });
  TABLES.kev = table('kev', function (d) { return records(d.kev); }, 'cve vendor product name added ransomware actor', {
    cve: 's c', vendor: 's v', product: 's p', name: 's n', added: 's a',
    year: ['n', function (r) { return Number(String(r.a || '').slice(0, 4)) || null; }],
    ransomware: ['b', function (r) { return r.r === 1; }],
    cwe: 'l w', actor: 'l x',
    visi: ['b', function (r) { return arr(r.x).length > 0 || r.m > 0; }]
  });

  var TABLE_NAMES = ['actors', 'techniques', 'countries', 'sectors', 'kev'];
  var OPS = ['=', '!=', '~', '>', '>=', '<', '<=', 'has'];

  function fail(message) { throw new Error(message); }

  // One regex: a quoted string, an operator or a word. Anything else is an error.
  var TOKEN = /^\s*(?:"((?:[^"\\]|\\.)*)"|(!=|>=|<=|=|~|>|<)|([^\s"=!<>~]+))/;

  function tokenize(text) {
    var tokens = [];
    var pos = 0;
    while (pos < text.length) {
      var rest = text.slice(pos);
      if (/^\s*$/.test(rest)) break;
      var m = TOKEN.exec(rest);
      if (!m) fail('Cannot read the query at "' + rest.trim().slice(0, 12) + '".');
      if (m[1] !== undefined) tokens.push({ type: 'str', value: m[1].replace(/\\(.)/g, '$1') });
      else if (m[2] !== undefined) tokens.push({ type: 'op', value: m[2] });
      else tokens.push({ type: 'word', value: m[3] });
      pos += m[0].length;
    }
    return tokens;
  }

  function fieldList(t) { return TABLES[t].names.join(', '); }

  function field(tableName, name) {
    var key = String(name).toLowerCase();
    var f = own(TABLES[tableName].fields, key);
    if (!f) fail('Unknown field ' + name + ' for ' + tableName + '. Try: ' + fieldList(tableName) + '.');
    return { name: key, type: f[0], get: f[1] };
  }

  function parse(text) {
    var q = String(text === null || text === undefined ? '' : text).trim();
    if (!q) fail('Type a query, such as: actors where visi=yes');
    if (q.length > MAX_LENGTH) fail('The query is longer than ' + MAX_LENGTH + ' characters.');
    var tokens = tokenize(q);
    var i = 0;
    var peek = function () { return tokens[i]; };
    var isWord = function (t, w) { return t && t.type === 'word' && t.value.toLowerCase() === w; };

    var first = tokens[i++];
    var tableName = first && first.type === 'word' ? first.value.toLowerCase() : '';
    if (!own(TABLES, tableName)) fail('Unknown table ' + (first ? first.value : '') + '. Try: ' + TABLE_NAMES.join(', ') + '.');

    var out = { table: tableName, where: [], sort: null, take: DEFAULT_TAKE, clamped: false };

    if (isWord(peek(), 'where')) {
      i++;
      for (;;) {
        var f = peek();
        if (!f || f.type !== 'word') fail('Expected a field after ' + (out.where.length ? '"and"' : '"where"') + '.');
        i++;
        var fd = field(tableName, f.value);
        var o = peek();
        var op = o && (o.type === 'op' ? o.value : isWord(o, 'has') ? 'has' : null);
        if (!op) fail('Expected an operator after ' + f.value + '. Use one of: ' + OPS.join(' ') + '.');
        i++;
        var v = peek();
        if (!v || v.type === 'op') fail('Expected a value after ' + f.value + ' ' + op + '.');
        i++;
        out.where.push(condition(fd, op, v.value));
        if (out.where.length > MAX_CONDS) fail('Use at most ' + MAX_CONDS + ' conditions.');
        if (isWord(peek(), 'and')) { i++; continue; }
        break;
      }
    }

    if (isWord(peek(), 'sort')) {
      i++;
      var s = peek();
      if (!s || s.type !== 'word') fail('Expected a field after "sort".');
      i++;
      var dir = 'asc';
      if (isWord(peek(), 'asc') || isWord(peek(), 'desc')) dir = tokens[i++].value.toLowerCase();
      out.sort = { field: field(tableName, s.value), dir: dir };
    }

    if (isWord(peek(), 'take')) {
      i++;
      var n = peek();
      if (!n || !/^\d+$/.test(n.value)) fail('Expected a number after "take".');
      i++;
      var take = Number(n.value);
      if (take > MAX_TAKE) { take = MAX_TAKE; out.clamped = true; }
      if (take < 1) fail('Take at least 1 row.');
      out.take = take;
    }

    if (i < tokens.length) fail('Did not expect "' + tokens[i].value + '" here. A query is: table where ... sort ... take N.');
    return out;
  }

  function bool(value) {
    var v = String(value).toLowerCase();
    if (v === 'yes' || v === 'true' || v === '1') return true;
    if (v === 'no' || v === 'false' || v === '0') return false;
    return null;
  }

  function condition(fd, op, raw) {
    var value = String(raw);
    if (fd.type === 'l' && op !== 'has' && op !== '~' && op !== '=' && op !== '!=') fail(fd.name + ' is a list: use has or ~.');
    if (fd.type === 'b') {
      if (op !== '=' && op !== '!=') fail(fd.name + ' is yes or no: use = or !=.');
      var b = bool(value);
      if (b === null) fail(fd.name + ' is yes or no, not ' + value + '.');
      return { field: fd, op: op, value: b };
    }
    if (op === 'has' && fd.type !== 'l') fail('has needs a list field; ' + fd.name + ' is not one. Try = or ~.');
    if (fd.type === 'n' && op !== '~') {
      if (!/^-?\d+(\.\d+)?$/.test(value)) fail(fd.name + ' is a number, not ' + value + '.');
      return { field: fd, op: op, value: Number(value) };
    }
    return { field: fd, op: op, value: value };
  }

  function low(v) { return String(v === null || v === undefined ? '' : v).toLowerCase(); }

  function test(c, record) {
    var v = c.field.get(record);
    var t = c.field.type;
    if (t === 'b') return c.op === '=' ? v === c.value : v !== c.value;
    if (t === 'l') {
      var want = low(c.value);
      var hit = arr(v).some(function (x) { return c.op === '~' ? low(x).indexOf(want) !== -1 : low(x) === want; });
      return c.op === '!=' ? !hit : hit;
    }
    if (c.op === '~') return v !== null && v !== undefined && low(v).indexOf(low(c.value)) !== -1;
    if (t === 'n') {
      if (typeof v !== 'number' || isNaN(v)) return c.op === '!=';
      return compare(v, c.value, c.op);
    }
    if (c.op === '=' || c.op === '!=') {
      var same = v !== null && v !== undefined && low(v) === low(c.value);
      return c.op === '=' ? same : !same;
    }
    if (v === null || v === undefined || v === '') return false;
    return compare(String(v), c.value, c.op);
  }

  function compare(a, b, op) {
    return op === '=' ? a === b : op === '!=' ? a !== b : op === '>' ? a > b : op === '>=' ? a >= b : op === '<' ? a < b : a <= b;
  }

  function sortKey(fd, record) {
    var v = fd.get(record);
    if (fd.type === 'l') return arr(v).length;
    if (fd.type === 'b') return v ? 1 : 0;
    return v;
  }

  // data: { actors, targets, techniques, kev }. -> { table, columns, rows, total, take, clamped }
  function run(query, data) {
    var q = typeof query === 'string' ? parse(query) : query;
    var t = TABLES[q.table];
    var all = t.rows(data || {});
    var matched = all.filter(function (r) { return q.where.every(function (c) { return test(c, r); }); });
    if (q.sort) {
      var fd = q.sort.field;
      var sign = q.sort.dir === 'desc' ? -1 : 1;
      matched = matched.map(function (r, i) { return [r, i]; }).sort(function (x, y) {
        var a = sortKey(fd, x[0]);
        var b = sortKey(fd, y[0]);
        var an = a === null || a === undefined || a === '';
        var bn = b === null || b === undefined || b === '';
        if (an || bn) return an === bn ? x[1] - y[1] : an ? 1 : -1;
        if (typeof a === 'string' || typeof b === 'string') {
          a = low(a);
          b = low(b);
        }
        return (a < b ? -1 : a > b ? 1 : 0) * sign || x[1] - y[1];
      }).map(function (p) { return p[0]; });
    }
    var cols = t.columns.map(function (name) { return t.fields[name]; });
    var rows = matched.slice(0, q.take).map(function (r) {
      var o = { record: r, values: [] };
      for (var i = 0; i < cols.length; i++) o.values.push(cols[i][1](r));
      return o;
    });
    return { table: q.table, columns: t.columns.slice(), rows: rows, total: matched.length, take: q.take, clamped: q.clamped };
  }

  // The data file a query needs, from its first word (null when it names no table).
  function fileFor(text) {
    var m = /^\s*([A-Za-z_]+)/.exec(String(text || ''));
    var t = m ? own(TABLES, m[1].toLowerCase()) : undefined;
    return t ? t.file : null;
  }

  root.VisiQuery = {
    parse: parse,
    run: run,
    fileFor: fileFor,
    tables: TABLE_NAMES.slice(),
    records: records,
    fields: function (name) { var t = own(TABLES, String(name)); return t ? t.names.slice() : []; }
  };
})(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : window);
