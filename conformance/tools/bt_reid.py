"""P8-10 group 24: a ref re-identifies the node, not just its role and name (`tests/test_reidentify.py`, `tests/test_reidentify_review.py`).

The real-binary classes drive `observe` and `act --ref` through `cli.main` in one process, change the page with a raw evaluate and read
`window.hit` and the session's ref table (`session.live(sid).refs`, `ref.fp`). Over the boundary the same story is `iris_observe` (its
nodes hold the refs, bound by index), a page change made BY THE PAGE (a control's `onmouseover`: a hover sends only mouse moves, and it
is a control outside the list), `iris_act ref=` and a text check of the page's own `HIT-<label>` line. A test that reads `ref.fp` or
`refs._by_token` has no boundary form: the claim it protects (a row is told from its neighbours, a credential never reaches the
fingerprint) is held by the act that is refused (`unverified:stale-ref`) or allowed, so those tests map to the case whose act decides it
and the note says so. The scripted-browser and pure-comparison classes are not boundary tests and are not listed.
"""
from gen_boundary_cases import case, drop, dup
from gen_security_cases import tool
from bt_lib import act, sess_case

OWNER = "P8-40"
R = "reidentify::"
RR = "reidentify_review::"

COMMON = """var o=document.getElementById('o');
function pick(b,p){var l=b.closest('li,tr,.card,x-item');window.hit=(p||'')+l.querySelector('.label').textContent;o.textContent='HIT-'+window.hit}
function li(n,x){return '<li><span class=label>'+n+'</span>'+(x||'')+'<button onclick="pick(this)">Delete</button></li>'}
function rot(){var l=document.querySelectorAll('.label'),t=[l[0].textContent,l[1].textContent,l[2].textContent];l[0].textContent=t[2];l[1].textContent=t[0];l[2].textContent=t[1]}
"""


def ctl(*pairs):
    return "".join("<button onmouseover=\"%s\">%s</button>" % (js, name) for name, js in pairs)


def page(items, controls="", script="", head="", after=""):
    return ("<!doctype html><title>Rows</title>%s<button id=save>Save</button>%s%s<div id=o>HIT-none</div>%s<script>%s%s</script>"
            % (head, items, after, controls, COMMON, script))


def rows(names, extra=None):
    return "<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span>%s<button onclick=\"pick(this)\">Delete</button></li>" % (n, (extra or {}).get(n, "")) for n in names)


# Save is nodes[0]; a Delete is the next node of each row unless a case says otherwise.
def obs(**binds):
    return tool("iris_observe", {"session": "$sid"}, bind=({k: "payload.nodes[%d].ref" % v for k, v in binds.items()} or None))


def hov(name):
    return act(verb="hover", role="button", name=name)


def text_is(expected):
    return tool("iris_check", {"session": "$sid", "check": "text", "expected": expected, "deadline": 0})


def clk(ref):
    return act(ref=ref, verb="click")


def rcase(slug, pg, steps, note):
    return sess_case("bt-reid-" + slug, OWNER, "reidentify", pg, steps, note)


def stale_after(slug, pg, mutate, note, idx=1, name="Rotate"):
    """observe, the page changes itself, act on the ref listed before: refused as stale and no row clicked."""
    rcase(slug, pg, [obs(d=idx), hov(name) if isinstance(name, str) else name, clk("$d"), text_is("HIT-none")], note)


def _build():
    L = page(rows(("Alpha", "Bravo", "Charlie")), ctl(("Rotate", "rot()")))
    stale_after("rotated-labels-on-a-list-are-stale", L, None,
                "a list whose plain-text labels rotate while its Delete buttons are kept: the ref listed for the first Delete is `unverified:stale-ref` and its reason says another row, "
                "the session verdict says so, and no row was clicked (`HIT-none`)")
    rcase("every-row-goes-stale-not-just-the-first", L,
          [obs(a=1, b=2, c=3), hov("Rotate"), clk("$a"), clk("$b"), clk("$c"), text_is("HIT-none")],
          "after the rotation every Delete ref of the list is `unverified:stale-ref`, not only the first, and no row is clicked")
    T = page("<table id=list>%s</table>" % "".join(
        "<tr><td class=label>%s</td><td><button onclick=\"pick(this)\">Delete</button></td></tr>" % n for n in ("Alpha", "Bravo", "Charlie")), ctl(("Rotate", "rot()")))
    stale_after("rotated-table-cells-are-stale", T, None, "the same rotation on a TABLE of rows (the label is a cell): the first Delete ref is `unverified:stale-ref`, no row clicked")
    C = page("<div id=list>%s</div>" % "".join(
        "<div class=card><span class=label>%s</span><div class=actions><button>Edit</button><button onclick=\"pick(this)\">Delete</button></div></div>" % n
        for n in ("Alpha", "Bravo", "Charlie")), ctl(("Rotate", "rot()")))
    stale_after("rotated-cards-with-no-row-markup-are-stale", C, None,
                "cards with no row markup at all (two divs, an Edit and a Delete): the rotation makes the first Delete ref (the listing's third node) stale", idx=2)
    rcase("an-untouched-card-still-acts", C, [obs(d=4), clk("$d"), text_is("HIT-Bravo")],
          "the second card's Delete ref on an untouched page acts: `acted` and the page says `HIT-Bravo`")
    G = page("<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span><button onclick=\"pick(this)\">Go</button><button onclick=\"pick(this,'2')\">Go</button></li>" % n for n in ("Alpha", "Bravo")),
        ctl(("Rotate", "var l=document.querySelectorAll('.label'),a=l[0].textContent;l[0].textContent=l[1].textContent;l[1].textContent=a"),
            ("Swap", "var l=document.querySelector('li');l.insertBefore(l.lastElementChild,l.querySelector('button'))")))
    rcase("rows-holding-two-lookalikes-go-stale-together", G, [obs(d=1, e=2), hov("Rotate"), clk("$d"), clk("$e"), text_is("HIT-none")],
          "a row holding two buttons with the same name: after the two labels swap the FIRST row's two Go refs are each `unverified:stale-ref` and nothing is clicked")
    rcase("the-second-button-of-an-untouched-row-acts", G, [obs(d=4), clk("$d"), text_is("HIT-2Bravo")],
          "the second Go of the second row on an untouched page acts and is the one wired to `2Bravo`: the index inside the row tells the twins apart")
    rcase("every-ref-acts-after-a-pause-and-a-check", L,
          [obs(a=1, b=2, c=3), tool("iris_check", {"session": "$sid", "check": "visible", "role": "button", "name": "Save", "deadline": 0}),
           tool("iris_pause", {"session": "$sid", "seconds": 0.3}), clk("$a"), text_is("HIT-Alpha"), clk("$b"), text_is("HIT-Bravo"), clk("$c"), text_is("HIT-Charlie")],
          "an untouched list: after a visible check and a 0.3 s pause every one of the three Delete refs acts and clicks its own row (`HIT-Alpha`, `HIT-Bravo`, `HIT-Charlie`)")
    # rows appended and inserted
    AP = page(rows(("Alpha", "Bravo", "Charlie")),
              ctl(("Append", "document.getElementById('list').insertAdjacentHTML('beforeend',li('Delta')+li('Echo'))"),
                  ("Prepend", "document.getElementById('list').insertAdjacentHTML('afterbegin',li('Zero'))"),
                  ("Shift", "var l=document.querySelectorAll('.label'),t=['Zero','Alpha','Bravo'];for(var i=0;i<3;i++)l[i].textContent=t[i];document.getElementById('list').insertAdjacentHTML('beforeend',li('Charlie'))"),
                  ("Remove", "document.querySelectorAll('#list li')[1].remove()")))
    rcase("rows-appended-below-leave-earlier-refs-good", AP,
          [obs(a=1, c=3), hov("Append"), clk("$a"), text_is("HIT-Alpha"), clk("$c"), text_is("HIT-Charlie")],
          "two rows appended below: the refs listed for Alpha and Charlie still act and click their own rows")
    rcase("a-keyed-insert-above-leaves-each-ref-on-its-own-row", AP, [obs(b=2), hov("Prepend"), clk("$b"), text_is("HIT-Bravo")],
          "a row inserted ABOVE with the nodes kept (they move down): the ref for Bravo still acts and clicks Bravo (refusing it would be a false stale)")
    rcase("a-keyless-insert-above-is-stale", AP, [obs(a=1), hov("Shift"), clk("$a"), text_is("HIT-none")],
          "the labels shift down one row and a NEW node lands at the bottom: the ref for Alpha's node now sits on the row labelled Zero and is `unverified:stale-ref`")
    rcase("a-removed-row-goes-stale-and-the-survivors-do-not", AP, [obs(a=1), hov("Remove"), clk("$a"), text_is("HIT-Alpha")],
          "the middle row is removed: the ref for Alpha, a survivor, still acts and clicks Alpha")
    # benign changes
    CK = page("<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span> <time class=t>12:00:0%d</time> ago<button onclick=\"pick(this)\">Delete</button></li>" % (n, i) for i, n in enumerate(("Alpha", "Bravo", "Charlie"))),
        ctl(("Tweak", "var b=document.querySelector('#list button');b.classList.add('hover');b.focus();var l=b.closest('li');l.classList.add('active');l.style.color='red'")),
        script="var k=0;setInterval(function(){k++;var t=document.querySelectorAll('.t');for(var i=0;i<t.length;i++)t[i].textContent=(10+(k%50))+':0'+((k+i)%10)},50)")
    rcase("a-clock-ticking-beside-the-button-is-not-a-change", CK, [obs(a=1), tool("iris_pause", {"session": "$sid", "seconds": 0.6}), clk("$a"), text_is("HIT-Alpha")],
          "a clock beside each Delete ticks every 50 ms (its digits change, its words never do): after 0.6 s the ref still acts and clicks Alpha")
    rcase("a-hover-class-and-focus-are-not-a-change", CK, [obs(a=1), hov("Tweak"), clk("$a"), text_is("HIT-Alpha")],
          "a hover class, focus, a class on the row and a colour are not a change of who the row is: the ref still acts and clicks Alpha")
    # text appended to the row
    TP = page(rows(("Alpha", "Bravo", "Charlie")),
              ctl(("Toast", "document.querySelector('#list li').insertAdjacentHTML('beforeend','<span>Saved!</span>')"),
                  ("ToastZed", "document.querySelector('#list li').insertAdjacentHTML('beforeend','<span>Saved!</span>');document.querySelector('.label').textContent='Zed'")),
              script="document.querySelectorAll('#list li').forEach(function(l){l.querySelector('button').addEventListener('mouseenter',function(){if(!l.querySelector('.tip')){var s=document.createElement('span');s.className='tip';s.textContent=' Remove this item permanently';l.appendChild(s)}document.getElementById('tips').textContent='tips='+document.querySelectorAll('.tip').length})})",
              after="<div id=tips>tips=0</div>")
    rcase("a-toast-appended-inside-the-row-is-not-a-change", TP, [obs(a=1), hov("Toast"), clk("$a"), text_is("HIT-Alpha")],
          "a toast appended inside the first row: the ref still acts and clicks Alpha")
    rcase("a-tooltip-the-pointer-brings-up-does-not-refuse", TP, [obs(b=2), clk("$b"), text_is("HIT-Bravo"), text_is("tips=1")],
          "the act lands the pointer on the button before it presses and the page inserts a tooltip in the row on mouseenter: the click is `acted` on Bravo and the page says `tips=1` (the premise)")
    rcase("a-row-rewritten-while-a-toast-sits-in-it-is-stale", TP, [obs(a=1), hov("ToastZed"), clk("$a"), text_is("HIT-none")],
          "the first row gets a toast AND its label is rewritten to Zed: the ref is `unverified:stale-ref` and nothing is clicked")
    # nesting and index
    NE = page(rows(("Alpha", "Bravo")), ctl(("Swap", "var b=document.getElementById('box');b.insertBefore(b.lastElementChild,b.firstElementChild)"),
                                           ("Wrap", "var u=document.getElementById('list'),w=document.createElement('div');u.parentNode.insertBefore(w,u);w.appendChild(u)")),
              head="<div id=box><button onclick=\"o.textContent='HIT-first'\">Go</button><button onclick=\"o.textContent='HIT-second'\">Go</button></div>")
    rcase("two-lookalike-siblings-that-swap-places-are-stale", NE, [obs(a=0, b=1), hov("Swap"), clk("$a"), clk("$b"), text_is("HIT-none")],
          "two lookalike Go buttons that swap places: BOTH refs are `unverified:stale-ref` (the index among lookalikes is part of the identity) and nothing is clicked")
    rcase("a-list-moved-under-a-new-wrapper-is-stale", NE, [obs(d=3), hov("Wrap"), clk("$d"), text_is("HIT-none")],
          "the list moved under a new wrapper element: the Delete ref is `unverified:stale-ref` (the nesting changed) and nothing is clicked")
    LO = ("<!doctype html><title>Lone</title><div id=bar><span id=status>Draft</span><button id=save onclick=\"document.getElementById('o').textContent='HIT-save'\">Save</button></div>"
          "<button onmouseover=\"document.getElementById('status').textContent='Saving the draft'\">Words</button><div id=o>HIT-none</div>")
    rcase("a-status-line-changing-words-spares-a-lone-button", LO, [obs(d=0), hov("Words"), clk("$d"), text_is("HIT-save")],
          "a lone Save button beside a status line that changes its words: the ref still acts (`HIT-save`): a unique control is not aged out by its surroundings")
    # other ref consumers
    rcase("a-drag-destination-ref-is-refused-when-stale", L,
          [obs(s=0, d=2), hov("Rotate"), act(ref="$s", verb="drag", to="$d")],
          "a stale ref as the DESTINATION of a drag (the source is the untouched Save): the act is not `acted` and the reason says the destination is not actionable")
    MU = page(rows(("Alpha", "Bravo", "Charlie")), ctl(("Report", "o.textContent='MUT-'+window.muts")),
              script="window.muts=0;new MutationObserver(function(m){window.muts+=m.length}).observe(document.documentElement,{attributes:true,childList:true,characterData:true,subtree:true})")
    rcase("the-reader-writes-nothing-to-the-page", MU, [obs(a=1), act(ref="$a", verb="hover"), hov("Report"), text_is("MUT-0")],
          "an observe and a hover act on a listed ref write nothing to the page: a MutationObserver over the whole document counted no mutation (`MUT-0`) before the report control wrote its own line")
    # review round: numbers, ages, frames, values, credentials, shadow, columns, tooltips
    IN = page("<table id=list>%s</table>" % "".join(
        "<tr><td class=label>%s</td><td>%s</td><td><button onclick=\"pick(this)\">Delete</button></td></tr>" % (n, amt)
        for n, amt in (("INV-1001", "$250.00"), ("INV-1002", "$75.10"), ("INV-1003", "$9.99"))), ctl(("Rotate", "rot()")))
    stale_after("rotated-invoice-ids-are-stale", IN, None,
                "rows identified by NUMBERS (invoice ids): rotating the id cells makes the first Delete ref `unverified:stale-ref` (digits are part of who a row is), no row clicked")
    rcase("an-untouched-invoice-table-acts-on-every-row", IN,
          [obs(a=1, b=2, c=3), clk("$a"), text_is("HIT-INV-1001"), clk("$b"), text_is("HIT-INV-1002"), clk("$c"), text_is("HIT-INV-1003")],
          "an untouched invoice table: every Delete ref acts on its own invoice")
    AG = page("<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span> <span class=age>%s</span><button onclick=\"pick(this)\">Delete</button></li>" % (n, a)
        for n, a in zip(("Alpha", "Bravo", "Charlie", "Delta"), ("3 min ago", "just now", "30 seconds ago", "in 5 minutes"))),
        ctl(("Age", "var a=document.querySelectorAll('.age'),t=['4 min ago','1 minute ago','31 seconds ago','in 4 minutes'];for(var i=0;i<4;i++)a[i].textContent=t[i]"),
            ("Tick", "document.querySelector('.label').textContent='Views: 1235'")),
              script="document.querySelector('.label').textContent='Views: 1234'")
    rcase("relative-time-phrases-that-tick-are-not-a-change", AG,
          [obs(a=1, b=2, c=3, d=4), hov("Age"), clk("$a"), text_is("HIT-Views: 1234"), clk("$b"), text_is("HIT-Bravo"),
           clk("$c"), text_is("HIT-Charlie"), clk("$d"), text_is("HIT-Delta")],
          "relative-time phrases that tick (`3 min ago` to `4 min ago`, `just now` to `1 minute ago`, `in 5 minutes` to `in 4 minutes`) are folded: every ref still acts and clicks its own row")
    rcase("a-counter-that-changes-in-place-is-stale-by-design", AG, [obs(a=1), hov("Tick"), clk("$a"), text_is("HIT-none")],
          "a bare number in the row's identifying text (`Views: 1234` to `Views: 1235`) IS part of who the row is: the ref is `unverified:stale-ref` after the change (the P6-04 trade), nothing clicked")
    FR = page(rows(("Alpha", "Bravo", "Charlie")), ctl(("Rotate", "rot()")), after="<iframe id=f srcdoc=\"<button>Inner</button>\"></iframe>")
    rcase("a-same-origin-iframe-does-not-poison-the-page", FR, [obs(s=0, b=2), clk("$s"), clk("$b"), text_is("HIT-Bravo")],
          "a page with a same-origin iframe (one frame ref, `Inner`): the page's own refs still act (`Save` and Bravo's Delete are `acted`), so the frame's nodes did not make every page ref unreadable")
    rcase("the-frame-ref-keeps-its-own-refusal", FR, [obs(i=5), clk("$i")],
          "the frame's own ref is `unverified:cross-frame` whatever its row says")
    rcase("rotated-labels-are-still-stale-with-a-frame-on-the-page", FR, [obs(d=1), hov("Rotate"), clk("$d"), text_is("HIT-none")],
          "with a frame on the page a rotation of the labels is still `unverified:stale-ref` and nothing is clicked")
    FV = ("<!doctype html><title>Rows</title><button id=save>Save</button><table id=list>%s</table><div id=o>HIT-none</div>"
          "<button onmouseover=\"var l=document.querySelectorAll('#list input'),t=[l[0].value,l[1].value,l[2].value];l[0].value=t[2];l[1].value=t[0];l[2].value=t[1]\">RotateV</button>"
          "<button onmouseover=\"document.querySelector('#list input').value='Alpha 2'\">Edit</button>"
          "<button onmouseover=\"document.querySelector('#list tr td').insertAdjacentHTML('beforeend','<input type=checkbox aria-label=Pick>')\">AddBox</button>"
          "<button onmouseover=\"document.querySelector('input[type=checkbox]').checked=true\">Tick</button>"
          "<script>function hv(b){document.getElementById('o').textContent='HIT-'+b.closest('tr').querySelector('input').value}</script>"
          % "".join("<tr><td><input aria-label=Item value=%s></td><td><button onclick=\"hv(this)\">Remove</button></td></tr>" % n for n in ("Alpha", "Bravo", "Charlie")))
    rcase("rotated-input-values-are-stale", FV, [obs(d=2), hov("RotateV"), clk("$d"), text_is("HIT-none")],
          "rows identified by a form control VALUE (an input per row): rotating the values makes the first Remove ref `unverified:stale-ref`, nothing removed")
    rcase("an-untouched-value-row-still-acts", FV, [obs(d=6), clk("$d"), text_is("HIT-Charlie")],
          "an untouched table of inputs: the third Remove ref acts on the row whose input says Charlie")
    rcase("a-value-edited-in-the-row-is-a-change-by-design", FV, [obs(d=2), hov("Edit"), clk("$d"), text_is("HIT-none")],
          "editing the field that names the row (`Alpha` to `Alpha 2`) costs a re-observe: the ref is `unverified:stale-ref` (the trade of reading values)")
    rcase("a-checkbox-is-part-of-the-row", FV, [obs(), hov("AddBox"), obs(d=3), hov("Tick"), clk("$d"), text_is("HIT-none")],
          "a checkbox added to the row, observed, then ticked is a change of the row: the Remove ref listed with the box unticked is `unverified:stale-ref` once it is ticked")
    CR = page("<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span><input aria-label=pw type=password value=hunter2-%s><span contenteditable style=\"-webkit-text-security:disc\">pin-%s</span>"
        "<input aria-label=note value=note-%s><button onclick=\"pick(this)\">Delete</button></li>" % (n, n, n[:1], n) for n in ("Alpha", "Bravo", "Charlie")),
        ctl(("Creds", "document.querySelectorAll('input[type=password]').forEach(function(p,i){p.value='swordfish-'+i});document.querySelectorAll('[contenteditable]').forEach(function(c,i){c.textContent='xxx-'+i})"),
            ("Notes", "document.querySelectorAll('input[aria-label=note]').forEach(function(p,i){p.value='other-'+i})")))
    rcase("changing-a-password-or-masked-text-changes-nothing", CR, [obs(d=3), hov("Creds"), clk("$d"), text_is("HIT-Alpha")],
          "a password value and a masked contenteditable change after the observe: the ref STILL acts and clicks Alpha, because a credential contributes a presence marker and nothing of its value to the fingerprint")
    rcase("a-plain-field-beside-a-credential-is-read", CR, [obs(d=3), hov("Notes"), clk("$d"), text_is("HIT-none")],
          "the control: a PLAIN text field in the same row changes after the observe and the ref is `unverified:stale-ref`, so the unchanged answer above is not a reader blind to inputs")
    SL = page("<nav><a href=#a>Home</a> <a href=#b>Docs</a> <a href=#c>Blog</a> <a href=#d>Pricing</a> <a href=#e>About</a></nav><div id=list>%s</div>" % "".join(
        "<x-item><span class=label>%s</span><button onclick=\"pick(this)\">Delete</button></x-item>" % n for n in ("Alpha", "Bravo", "Charlie")), ctl(("Rotate", "rot()")),
        script="customElements.define('x-item',class extends HTMLElement{constructor(){super();this.attachShadow({mode:'open'}).innerHTML='<li><slot></slot></li>'}})")
    rcase("a-slotted-row-with-a-shadow-list-item-rotated-is-stale", SL, [obs(d=6), hov("Rotate"), clk("$d"), text_is("HIT-none")],
          "a custom element whose shadow root holds the `li` and a slot (the label and the button are light children) under a five-link nav: rotating the labels makes the first Delete ref `unverified:stale-ref`")
    rcase("an-untouched-slotted-row-acts", SL, [obs(d=7), clk("$d"), text_is("HIT-Bravo")],
          "the same slotted rows untouched: the second Delete ref acts and clicks Bravo")
    SH = page("<ul id=list>%s</ul>" % "".join(
        "<li><x-lbl data-n=%s></x-lbl><button onclick=\"var l=this.closest('li');window.hit=l.querySelector('x-lbl').shadowRoot.textContent;o.textContent='HIT-'+window.hit\">Delete</button></li>" % n
        for n in ("Alpha", "Bravo", "Charlie")),
        ctl(("Rotate", "var h=document.querySelectorAll('x-lbl'),t=[];h.forEach(function(x){t.push(x.shadowRoot.textContent)});h[0].shadowRoot.textContent=t[2];h[1].shadowRoot.textContent=t[0];h[2].shadowRoot.textContent=t[1]")),
        script="customElements.define('x-lbl',class extends HTMLElement{connectedCallback(){this.attachShadow({mode:'open'}).textContent=this.dataset.n}})")
    rcase("a-label-rewritten-inside-a-shadow-root-is-stale", SH, [obs(d=1), hov("Rotate"), clk("$d"), text_is("HIT-none")],
          "a row whose label lives inside an open shadow root of a child: rewriting the three roots makes the first Delete ref `unverified:stale-ref`")

    def wide(lead):
        cells = "".join("<td>c%d</td>" % n for n in range(lead))
        return page("<table id=list>%s</table>" % "".join(
            "<tr>%s<td class=label>%s</td><td><button onclick=\"pick(this)\">Delete</button></td></tr>" % (cells, n) for n in ("Acme", "Globex", "Initech")), ctl(("Rotate", "rot()")))
    stale_after("a-name-in-the-fifth-column-is-compared", wide(4), None,
                "a name behind four constant cells: rotating the names makes the first Delete ref `unverified:stale-ref`")
    rcase("a-name-past-the-twelfth-run-is-not-compared", wide(13), [obs(d=1), hov("Rotate"), clk("$d"), text_is("HIT-Initech")],
          "THE DOCUMENTED RESIDUAL (only the first 12 text runs of a row, or its first 400 characters, are compared): a name behind 13 constant cells is not compared, so the rotated ref is `acted` and clicks Initech. "
          "A port that compared more would read different here, on purpose: this pins a gap, not wanted behaviour")
    TI = page("<ul id=list>%s</ul>" % "".join(
        "<li><span class=label>%s</span><button onclick=\"pick(this)\">Delete</button></li>" % n for n in "ABCDE"),
        ctl(("TipRot", "document.querySelector('#list li').insertAdjacentHTML('afterbegin','<span role=tooltip>tip</span>');rot()")),
        script="var mk=[function(s,b,i){s.setAttribute('role','tooltip')},function(s,b,i){s.className='tooltip'},function(s,b,i){s.setAttribute('data-tooltip','')},"
               "function(s,b,i){s.setAttribute('popover','manual')},function(s,b,i){s.id='tip-'+i;b.setAttribute('aria-describedby','tip-'+i)}];"
               "document.querySelectorAll('#list li').forEach(function(l,i){var b=l.querySelector('button');b.addEventListener('mouseenter',function(){"
               "if(l.querySelector('[data-m]'))return;var s=document.createElement('span');s.setAttribute('data-m','1');s.textContent='Remove this row ('+i+')';mk[i](s,b,i);"
               "l.insertBefore(s,l.firstChild);if(s.hasAttribute('popover'))s.showPopover();document.getElementById('tips').textContent='tips='+document.querySelectorAll('[data-m]').length})})",
        after="<div id=tips>tips=0</div>")
    rcase("every-tooltip-mechanism-lets-the-act-proceed", TI,
          [obs(a=1, b=2, c=3, d=4, e=5), clk("$a"), text_is("HIT-A"), clk("$b"), text_is("HIT-B"), clk("$c"), text_is("HIT-C"), clk("$d"), text_is("HIT-D"), clk("$e"), text_is("HIT-E"), text_is("tips=5")],
          "five tooltips, one per mechanism (role=tooltip, class tooltip, data-tooltip, popover, aria-describedby), each inserted AT THE START of the row when the pointer arrives: every click is `acted` on its own row and the page says `tips=5` (the premise)")
    rcase("a-rotation-is-still-stale-with-the-tooltips-in-place", TI, [obs(a=1), hov("TipRot"), clk("$a"), text_is("HIT-none")],
          "a tooltip inserted ahead of the row AND the labels rotated: the ref is still `unverified:stale-ref`")


_build()

N = R
case(N + "TestRotatedPlainTextLabels::rotated_labels_make_the_first_delete_ref_stale", "bt-reid-rotated-labels-on-a-list-are-stale")
dup(N + "TestRotatedPlainTextLabels::with_a_check_between_it_is_still_stale", "bt-burn-reused-node-unchanged-listing-with-a-check-between",
    note="the same list shape (plain-text labels rotated on reused Delete buttons) with a check between the observe and the act")
case(N + "TestRotatedPlainTextLabels::every_row_goes_stale_not_just_the_first", "bt-reid-every-row-goes-stale-not-just-the-first")
drop(N + "TestRotatedPlainTextLabels::the_older_behaviour_is_what_an_unfingerprinted_table_does", "white-box",
     "the REVERT CONTROL flips `session.refs.fingerprint = False` on the live session and shows the old `acted` on Charlie: a switch no door of iris exposes (a scratch table of a check is the one place a table does not "
     "fingerprint, and it acts through none). The protection it gives (the stale refusal is not vacuous) is held by the cases that read the same act as `acted` when the page is untouched")
case(N + "TestRotatedTableRows::rotated_cells_make_the_ref_stale", "bt-reid-rotated-table-cells-are-stale")
case(N + "TestRotatedCardsWithNoRowMarkup::rotated_labels_make_the_ref_stale", "bt-reid-rotated-cards-with-no-row-markup-are-stale")
case(N + "TestRotatedCardsWithNoRowMarkup::an_untouched_card_still_acts", "bt-reid-an-untouched-card-still-acts")
case(N + "TestARowHoldingTwoLookalikes::rotated_labels_make_both_buttons_stale", "bt-reid-rows-holding-two-lookalikes-go-stale-together")
case(N + "TestARowHoldingTwoLookalikes::the_second_button_of_an_untouched_row_acts", "bt-reid-the-second-button-of-an-untouched-row-acts")
case(N + "TestAnUntouchedPageStillActs::every_ref_acts_after_a_pause_and_a_check", "bt-reid-every-ref-acts-after-a-pause-and-a-check")
dup(N + "TestAnUntouchedPageStillActs::a_reobserve_after_the_rotation_acts_on_the_right_row", "bt-burn-fresh-observe-after-the-change-acts-on-the-right-row")
case(N + "TestRowsAppendedAndInserted::rows_appended_below_leave_earlier_refs_good", "bt-reid-rows-appended-below-leave-earlier-refs-good")
case(N + "TestRowsAppendedAndInserted::a_keyed_insert_above_leaves_each_ref_on_its_own_row", "bt-reid-a-keyed-insert-above-leaves-each-ref-on-its-own-row")
case(N + "TestRowsAppendedAndInserted::a_keyless_insert_above_is_stale", "bt-reid-a-keyless-insert-above-is-stale")
case(N + "TestRowsAppendedAndInserted::a_removed_row_goes_stale_and_the_survivors_do_not", "bt-reid-a-removed-row-goes-stale-and-the-survivors-do-not",
     note="the test's title says the removed row goes stale; its body only acts on a survivor, which is what the case does")
case(N + "TestBenignChangesAreNotStale::a_clock_ticking_beside_the_button_is_not_a_change", "bt-reid-a-clock-ticking-beside-the-button-is-not-a-change")
case(N + "TestBenignChangesAreNotStale::a_hover_class_and_focus_are_not_a_change", "bt-reid-a-hover-class-and-focus-are-not-a-change")
case(N + "TestTextAppendedToTheRowIsNotAChange::a_toast_appended_inside_the_row_is_not_a_change", "bt-reid-a-toast-appended-inside-the-row-is-not-a-change")
case(N + "TestTextAppendedToTheRowIsNotAChange::a_tooltip_inserted_when_the_pointer_arrives_does_not_refuse_the_click", "bt-reid-a-tooltip-the-pointer-brings-up-does-not-refuse")
case(N + "TestTextAppendedToTheRowIsNotAChange::a_row_whose_label_is_rewritten_while_a_tooltip_sits_in_it_is_still_stale", "bt-reid-a-row-rewritten-while-a-toast-sits-in-it-is-stale")
case(N + "TestNestingAndIndex::two_lookalike_siblings_that_swap_places_are_both_stale", "bt-reid-two-lookalike-siblings-that-swap-places-are-stale")
case(N + "TestNestingAndIndex::a_list_moved_under_a_new_wrapper_is_stale", "bt-reid-a-list-moved-under-a-new-wrapper-is-stale")
case(N + "TestALoneControlIsNotAgedOutByItsSurroundings::a_status_line_changing_its_words_does_not_stale_a_unique_button", "bt-reid-a-status-line-changing-words-spares-a-lone-button")
case(N + "TestTheOtherRefConsumers::a_drag_destination_ref_is_refused_when_stale", "bt-reid-a-drag-destination-ref-is-refused-when-stale")
drop(N + "TestTheOtherRefConsumers::a_session_observe_records_one_fingerprint_per_listed_ref", "white-box",
     "counts `ref.fp` on the session's ref table (`session.live(sid).refs._by_token`) and the `i` of each fingerprint: no door shows a fingerprint. What it protects (every listed ref is read, so none of the page's refs is a false stale) is the boundary "
     "claim of the cases that act on every listed ref of an untouched page (`bt-reid-every-ref-acts-after-a-pause-and-a-check`, `bt-reid-an-untouched-invoice-table-acts-on-every-row`)")
case(N + "TestTheOtherRefConsumers::the_reader_writes_nothing_to_the_page", "bt-reid-the-reader-writes-nothing-to-the-page",
     note="the test compares `outerHTML` before and after; the page's own MutationObserver is the boundary form (it also sees an attribute or a text node)")

RV = RR
case(RV + "TestRowsIdentifiedByNumbers::rotated_invoice_ids_make_the_ref_stale", "bt-reid-rotated-invoice-ids-are-stale")
case(RV + "TestRowsIdentifiedByNumbers::the_digits_are_in_the_fingerprint_not_folded_away", "bt-reid-rotated-invoice-ids-are-stale",
     note="PARTLY: the test reads three different `d` digests off the ref table; the boundary form is that rotating the digit-bearing ids is stale (a digest that folded digits away would call it current)")
case(RV + "TestRowsIdentifiedByNumbers::an_untouched_invoice_table_acts_on_every_row", "bt-reid-an-untouched-invoice-table-acts-on-every-row")
case(RV + "TestTickingTimeIsFoldedAndNothingElseIs::relative_time_phrases_that_tick_are_not_a_change", "bt-reid-relative-time-phrases-that-tick-are-not-a-change")
case(RV + "TestTickingTimeIsFoldedAndNothingElseIs::a_counter_that_changes_in_place_is_stale_by_design", "bt-reid-a-counter-that-changes-in-place-is-stale-by-design")
case(RV + "TestASameOriginIframeDoesNotPoisonThePage::the_page_buttons_still_act", "bt-reid-a-same-origin-iframe-does-not-poison-the-page")
case(RV + "TestASameOriginIframeDoesNotPoisonThePage::no_page_ref_is_unfingerprinted", "bt-reid-a-same-origin-iframe-does-not-poison-the-page",
     note="PARTLY: the test asserts every page ref's `fp` is a dict; an unfingerprinted ref fails OPEN (acts by role and name), so the boundary shows it only by the rotated-label case with a frame (stale) and the page refs acting")
case(RV + "TestASameOriginIframeDoesNotPoisonThePage::a_frame_ref_is_not_read_at_all", "bt-reid-the-frame-ref-keeps-its-own-refusal",
     note="PARTLY: the test reads `fp` None of the frame ref; the boundary form is its own refusal, `unverified:cross-frame`")
case(RV + "TestASameOriginIframeDoesNotPoisonThePage::the_frame_ref_keeps_its_own_refusal", "bt-reid-the-frame-ref-keeps-its-own-refusal")
case(RV + "TestASameOriginIframeDoesNotPoisonThePage::rotated_labels_are_still_stale_with_a_frame_on_the_page", "bt-reid-rotated-labels-are-still-stale-with-a-frame-on-the-page")
case(RV + "TestRowsIdentifiedByAFormControlValue::rotated_input_values_make_the_ref_stale", "bt-reid-rotated-input-values-are-stale")
case(RV + "TestRowsIdentifiedByAFormControlValue::an_untouched_row_still_acts", "bt-reid-an-untouched-value-row-still-acts")
case(RV + "TestRowsIdentifiedByAFormControlValue::a_value_typed_into_the_row_is_a_change_by_design", "bt-reid-a-value-edited-in-the-row-is-a-change-by-design",
     note="the page sets the value from a hover handler (programmatically, as the test's evaluate did), not by typing")
case(RV + "TestRowsIdentifiedByAFormControlValue::a_checkbox_is_part_of_the_row", "bt-reid-a-checkbox-is-part-of-the-row")
case(RV + "TestACredentialValueIsNeverHashed::changing_a_password_or_a_masked_text_changes_nothing_in_the_fingerprint", "bt-reid-changing-a-password-or-masked-text-changes-nothing")
case(RV + "TestACredentialValueIsNeverHashed::a_plain_field_beside_it_is_read", "bt-reid-a-plain-field-beside-a-credential-is-read")
case(RV + "TestACredentialValueIsNeverHashed::the_stored_fingerprints_carry_no_secret_text", "bt-reid-changing-a-password-or-masked-text-changes-nothing",
     note="PARTLY: the test dumps the stored fingerprints and looks for `hunter2` and `pin-`; no door shows a fingerprint. The boundary form is that changing the credential values moves nothing (the ref is `current`), which a fingerprint that carried them could not do")
case(RV + "TestASlottedRowWithAShadowListItem::rotated_labels_make_the_ref_stale", "bt-reid-a-slotted-row-with-a-shadow-list-item-rotated-is-stale")
case(RV + "TestASlottedRowWithAShadowListItem::each_row_digests_its_own_label_not_the_nav", "bt-reid-a-slotted-row-with-a-shadow-list-item-rotated-is-stale",
     note="PARTLY: the test reads three distinct digests of at most two runs; the boundary form is the rotation being stale (a digest of the nav would be the same for all three rows and call it current)")
case(RV + "TestASlottedRowWithAShadowListItem::an_untouched_slotted_row_acts", "bt-reid-an-untouched-slotted-row-acts")
case(RV + "TestALabelInsideAShadowRoot::a_label_rewritten_inside_the_root_makes_the_ref_stale", "bt-reid-a-label-rewritten-inside-a-shadow-root-is-stale")
case(RV + "TestALabelInsideAShadowRoot::each_row_reads_its_own_label", "bt-reid-a-label-rewritten-inside-a-shadow-root-is-stale",
     note="PARTLY: the test reads three distinct digests; the boundary form is the rotation of the shadow labels being stale")
case(RV + "TestANameInTheFifthColumn::rotated_names_make_the_ref_stale", "bt-reid-a-name-in-the-fifth-column-is-compared")
case(RV + "TestTheCapOnWhatIsCompared::a_name_past_the_twelfth_run_is_not_compared", "bt-reid-a-name-past-the-twelfth-run-is-not-compared")
case(RV + "TestATooltipInsertedAheadOfTheRow::every_mechanism_lets_the_act_proceed", "bt-reid-every-tooltip-mechanism-lets-the-act-proceed")
case(RV + "TestATooltipInsertedAheadOfTheRow::a_rotation_is_still_stale_with_the_tooltips_in_place", "bt-reid-a-rotation-is-still-stale-with-the-tooltips-in-place")
