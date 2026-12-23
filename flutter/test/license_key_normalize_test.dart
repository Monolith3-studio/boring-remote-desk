// 1.9.3: a License key works however it's typed or pasted (Jason: lowercase, no dashes).
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_hbb/desktop/widgets/license_key_field.dart';

void main() {
  test('capitals, dashes and spaces do not matter', () {
    for (final typed in [
      'BLL-7K2M-QP4R-X9ZT',
      'bll-7k2m-qp4r-x9zt',
      'BLL7K2MQP4RX9ZT',
      'bll7k2mqp4rx9zt',
      '  bll 7k2m qp4r x9zt  ',
      'BLL_7K2M.QP4R X9ZT',
      '7K2M-QP4R-X9ZT',
      '7k2mqp4rx9zt',
      'License key: BLL-7K2M-QP4R-X9ZT',
      'BLL-7K2M-QP4R-X9ZT\n',
    ]) {
      expect(normalizeLicenseKey(typed), 'BLL-7K2M-QP4R-X9ZT', reason: typed);
    }
  });

  test('look-alike letters become the digits the store uses (keys have no I, L, O or U)', () {
    expect(normalizeLicenseKey('bll-oooo-iiii-llll'), 'BLL-0000-1111-1111');
  });

  test('anything that is not a Boring Labs key is left as typed, trimmed', () {
    expect(normalizeLicenseKey('  VOI-abc.def  '), 'VOI-abc.def');
    expect(normalizeLicenseKey('short'), 'short');
    expect(normalizeLicenseKey(''), '');
  });
}
