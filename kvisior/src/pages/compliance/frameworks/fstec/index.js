import { ISOLATION } from './isolation';
import { VULN } from './vuln';
import { CONFIG } from './config';
import { INTEGRITY, AUDIT, HOST_OS, ACCESS } from './audit';

const FSTEC = [...HOST_OS, ...ISOLATION, ...VULN, ...CONFIG, ...INTEGRITY, ...AUDIT, ...ACCESS];
export { FSTEC };
