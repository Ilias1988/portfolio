import { parseAddress, parsePrefix, subnet } from '../../lib/ipv4';

const layers = [
  {
    purpose: 'Give applications a shared language for requests and replies.',
    tools: 'HTTP for web pages, Domain Name System (DNS) for names', unit: 'Application message',
    example: 'A browser asks the practice server for /lesson.html.',
    check: 'An HTTP 404 means a server replied. Check the requested path and file name.',
    adjacent: 'Hands the message to presentation functions for encoding.',
  },
  {
    purpose: 'Represent data so the receiver can interpret the bytes.',
    tools: 'UTF-8 text encoding, JPEG images', unit: 'Encoded data',
    example: 'The server encodes a Greek heading as UTF-8 bytes.',
    check: 'If letters look garbled, compare the declared character set with the file encoding.',
    adjacent: 'Translates application data above into a form the session can exchange below.',
  },
  {
    purpose: 'Coordinate a conversation and track where work can resume.',
    tools: 'OSI session protocol, application checkpoints', unit: 'Session data',
    example: 'A file transfer records a checkpoint so it can resume after an interruption.',
    check: 'If a transfer restarts from zero, check whether both applications support resuming.',
    adjacent: 'Organizes exchanges for presentation services over the transport connection.',
  },
  {
    purpose: 'Deliver data to the right application using port numbers.',
    tools: 'TCP, User Datagram Protocol (UDP)', unit: 'TCP segment or UDP datagram',
    example: 'TCP puts arriving bytes in order before the web server reads them.',
    check: 'If the local server refuses a connection, check its configured port and service state.',
    adjacent: 'Carries the conversation above using packets supplied by the network layer.',
  },
  {
    purpose: 'Use logical addresses and routes to select the next hop.',
    tools: 'IPv4, IPv6, routers', unit: 'IP packet',
    example: 'Kali compares the server address with its routes to choose a direct link or a gateway.',
    check: 'If Linux reports “Network is unreachable”, look for a matching route and check the prefix.',
    adjacent: 'Wraps transport data in an IP packet and passes it to the data link layer.',
  },
  {
    purpose: 'Move a frame between neighbors on one link.',
    tools: 'Ethernet, Wi-Fi framing, virtual switches', unit: 'Frame',
    example: 'A virtual switch forwards a frame using the destination MAC address.',
    check: 'If two local guests cannot communicate, check that they share the intended virtual switch.',
    adjacent: 'Wraps the network packet in a frame and hands its bits to the physical layer.',
  },
  {
    purpose: 'Carry bits as signals across a medium.',
    tools: 'Copper Ethernet, optical fiber, radio', unit: 'Bits carried by signals',
    example: 'A physical adapter turns a stream of bits into electrical signals on a cable.',
    check: 'For a guest showing no carrier, check the virtual cable setting. It simulates physical link state.',
    adjacent: 'Supplies the data link layer with received bits. The medium is the bottom of the stack.',
  },
];

const panel = document.querySelector<HTMLElement>('#layer-info')!;
const buttons = document.querySelectorAll<HTMLButtonElement>('#net-lab .layers button');
function showLayer(index: number) {
  const { purpose, tools, unit, example, check, adjacent } = layers[index];
  buttons.forEach((button, i) => button.setAttribute('aria-pressed', String(i === index)));
  panel.querySelector('h3')!.textContent = 'Layer ' + (7 - index) + ' · ' + buttons[index].textContent!.slice(1).trim();
  panel.querySelector('p')!.textContent = purpose;
  const fields = [tools, unit, example, check, adjacent];
  panel.querySelectorAll('dd').forEach((value, i) => value.textContent = fields[i]);
}
buttons.forEach((button, i) => button.onclick = () => showLayer(i));
showLayer(4);

const address = document.querySelector<HTMLInputElement>('#ip-input')!;
const prefix = document.querySelector<HTMLInputElement>('#prefix-input')!;
const slider = document.querySelector<HTMLInputElement>('#ip-calc input[type=range]')!;
const results = document.querySelector<HTMLElement>('#ip-results')!;
const error = document.querySelector<HTMLElement>('#ip-error')!;
const bits = results.querySelector('.bits')!;

function drawBits(ip: ReturnType<typeof subnet>) {
  bits.replaceChildren();
  ip.address.split('.').forEach((decimal, i) => {
    const octet = document.createElement('div');
    const label = document.createElement('strong');
    label.textContent = decimal;
    octet.append(label);
    const digits = ip.binary.slice(i * 8, i * 8 + 8);
    const cut = Math.max(0, Math.min(8, ip.prefix - i * 8));
    for (const [type, value] of [['network', digits.slice(0, cut)], ['host', digits.slice(cut)]]) {
      if (!value) continue;
      const span = document.createElement('span');
      span.className = type;
      span.textContent = value;
      octet.append(span);
    }
    bits.append(octet);
  });
  results.querySelector('.key .network')!.textContent = ip.prefix + (ip.prefix === 1 ? ' network bit' : ' network bits');
  results.querySelector('.key .host')!.textContent = (32 - ip.prefix) + (ip.prefix === 31 ? ' host bit' : ' host bits');
}

function calculate() {
  const ip = parseAddress(address.value);
  const length = parsePrefix(prefix.value);
  address.setAttribute('aria-invalid', String(ip === null));
  prefix.setAttribute('aria-invalid', String(length === null));
  if (length !== null) slider.value = String(length);
  results.hidden = ip === null || length === null;
  error.textContent = [
    ip === null ? 'Enter four decimal octets from 0 to 255 without leading zeros, e.g. 192.168.1.25.' : '',
    length === null ? 'Enter a whole prefix from 0 to 32, e.g. 24 or /24.' : '',
  ].filter(Boolean).join(' ');
  if (ip === null || length === null) return;

  const block = subnet(ip, length);
  const values = { ...block, input: block.address + '/' + length };
  results.querySelectorAll<HTMLElement>('[data-value]').forEach(field => {
    const value = values[field.dataset.value as keyof typeof values];
    field.textContent = value?.toLocaleString('en-US') ?? 'N/A';
  });
  drawBits(block);
  const note = length === 0 ? 'The default route covers all IPv4 space. Its upper bound is the limited broadcast address. Host assignments and a subnet broadcast do not apply.'
    : length === 31 ? 'Point-to-point link (RFC 3021). Both endpoints are usable. There is no separate broadcast address.'
    : length === 32 ? 'Single host route. The only address is both the start and end. There is no broadcast address.'
    : block.address === block.network ? 'The input is the network address. Choose an interior address for a host.'
    : block.address === block.broadcast ? 'The input is the subnet broadcast. Choose an interior address for a host.'
    : 'The input falls between the network and broadcast addresses.';
  results.querySelector('#ip-summary')!.textContent = 'Network ' + block.network + '/' + length + ' · ' +
    (block.hosts === null ? 'Default route' : block.hosts.toLocaleString('en-US') + (block.hosts === 1 ? ' host' : ' hosts'));
  results.querySelector('#ip-class')!.textContent = 'Input address · ' + block.classification;
  results.querySelector('#ip-note')!.textContent = note + ' Counts describe address positions only. Special uses and local reservations can limit assignment.';
}
address.oninput = prefix.oninput = calculate;
slider.oninput = () => { prefix.value = slider.value; calculate(); };
document.querySelectorAll<HTMLButtonElement>('#ip-calc [data-ip]').forEach(button => {
  button.onclick = () => {
    [address.value, prefix.value] = button.dataset.ip!.split('/');
    calculate();
  };
});
calculate();

const tasks = [
  ['Find the network', 'What is the network address of 10.4.7.91/24?', 'Clear the final eight bits.', '10.4.7.0', 'The first three octets stay fixed. All host bits become zero.'],
  ['Write the mask', 'Which dotted decimal mask corresponds to 172.16.8.9/20?', 'Count two full octets and four more ones.', '255.255.240.0', 'The third octet is 11110000, or 128 + 64 + 32 + 16.'],
  ['Find the broadcast', 'What is the broadcast address for 192.0.2.146/27?', 'Find the multiple of 32 just below 146, then add 31.', '192.0.2.159', 'The block starts at .128. The next block begins at .160, so .159 closes this one.'],
  ['Count hosts', 'How many usable host positions does 192.168.3.40/28 have?', 'Four host bits give sixteen positions. Reserve the two boundaries.', '14', 'The network is .32 and the broadcast is .47. Hosts run from .33 through .46.'],
  ['Find the first host', 'What is the first usable address in the subnet containing 198.51.100.178/26?', 'The blocks start at 0, 64, 128 and 192. Add one to the matching start.', '198.51.100.129', 'The network starts at .128. Hosts run from .129 to .190.'],
  ['Find the peer', 'One end of a point-to-point /31 is 203.0.113.15. What is the other IPv4 address?', 'The two addresses form an even and odd pair. Both endpoints are usable.', '203.0.113.14', 'The final bit changes from 1 to 0. RFC 3021 allows both .14 and .15.'],
];
const practice = document.querySelector<HTMLFormElement>('#subnet-practice')!;
const select = practice.querySelector('select')!;
const response = practice.querySelector('input')!;
const progress = practice.querySelector('progress')!;
const feedback = practice.querySelector<HTMLElement>('[role=status]')!;
const hint = practice.querySelector('details')!;
const solved = new Set<number>();
progress.max = tasks.length;
tasks.forEach(([title], i) => select.add(new Option((i + 1) + '. ' + title, String(i))));

function loadTask(index: number) {
  select.selectedIndex = index;
  practice.querySelector('#task')!.textContent = tasks[index][1];
  hint.querySelector('p')!.textContent = tasks[index][2];
  hint.open = false;
  response.value = '';
  progress.value = solved.size;
  feedback.textContent = (solved.has(index) ? 'Already solved. ' : '') + solved.size + '/' + tasks.length + ' solved.';
}
select.onchange = () => loadTask(select.selectedIndex);
response.oninput = () => feedback.textContent = '';
practice.onsubmit = event => {
  event.preventDefault();
  const i = select.selectedIndex;
  const [, , tip, expected, why] = tasks[i];
  const ok = response.value.trim() === expected;
  if (ok) solved.add(i);
  progress.value = solved.size;
  feedback.textContent = (ok ? 'Correct. ' + why : 'Try again. ' + tip) + ' ' + solved.size + '/' + tasks.length + ' solved.';
};
practice.querySelector<HTMLButtonElement>('button[type=button]')!.onclick = () => {
  loadTask((select.selectedIndex + 1) % tasks.length);
  response.focus();
};
practice.onreset = () => { solved.clear(); loadTask(0); };
loadTask(0);

const quiz = document.querySelector<HTMLFormElement>('#subnet-quiz')!;
const score = quiz.querySelector<HTMLElement>('[role=status]')!;
const questions: [string, string[], number, string][] = [
  ['Which OSI layer selects the next hop using an IP address?', ['Transport', 'Network', 'Data Link'], 1, 'The network layer uses routes. The data link layer delivers a frame to the chosen neighbor.'],
  ['What carries the IP packet over one Ethernet link?', ['A frame', 'A TCP segment', 'An HTTP header'], 0, 'Ethernet wraps the packet in a frame. The TCP segment travels inside the packet.'],
  ['Which decimal value matches 11000000?', ['128', '224', '192'], 2, 'The two leftmost positions contribute 128 and 64.'],
  ['How many addresses are in a /25, including both boundaries?', ['126', '128', '254'], 1, 'Seven host bits give 128 addresses. A conventional /25 has 126 usable host positions.'],
  ['Which address belongs to an RFC 1918 private block?', ['172.32.0.1', '192.0.2.5', '172.20.0.1'], 2, 'The private 172 block includes second octets 16 through 31. The 192.0.2 block is for documentation.'],
  ['How many endpoints can use an RFC 3021 point-to-point /31?', ['Two', 'One', 'Zero'], 0, 'Both values identify endpoints. Neither is set aside as a subnet broadcast.'],
];
const submit = quiz.querySelector('button')!;
const rows = questions.map(([question, options], i) => {
  const row = document.createElement('fieldset');
  const legend = document.createElement('legend');
  legend.textContent = (i + 1) + '. ' + question;
  row.append(legend);
  options.forEach((text, index) => {
    const label = document.createElement('label');
    const radio = document.createElement('input');
    radio.type = 'radio';
    radio.required = true;
    radio.name = 'question-' + i;
    radio.value = String(index);
    label.append(radio, ' ' + text);
    row.append(label);
  });
  const note = document.createElement('p');
  note.id = 'reason-' + i;
  row.setAttribute('aria-describedby', note.id);
  row.append(note);
  quiz.insertBefore(row, submit);
  return { row, note };
});
function clearQuiz() {
  score.textContent = '';
  rows.forEach(({note}) => note.textContent = '');
}
quiz.onchange = clearQuiz;
quiz.onreset = () => { clearQuiz(); quiz.querySelector('input')!.focus(); };
quiz.onsubmit = event => {
  event.preventDefault();
  let correct = 0;
  rows.forEach(({row, note}, i) => {
    const ok = Number(row.querySelector<HTMLInputElement>(':checked')!.value) === questions[i][2];
    if (ok) correct++;
    note.textContent = (ok ? 'Correct. ' : 'Review. ') + questions[i][3];
  });
  score.textContent = correct + '/' + questions.length + ' correct. Each question now includes an explanation.';
  score.focus();
};
