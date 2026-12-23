import { useTranslation } from 'react-i18next';
import { Input } from 'antd';

import { FormField } from '@/components/form/rhf';

export default function QFastFields() {
  const { t } = useTranslation();
  return (
    <FormField
      label={t('pages.inbounds.form.qfast.psk')}
      name={['settings', 'psk']}
      required
      rules={{ required: 'pages.inbounds.form.qfast.pskRequired' }}
    >
      <Input />
    </FormField>
  );
}
