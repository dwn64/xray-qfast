import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Input,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
import type { TableColumnsType } from 'antd';
import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  CheckCircleOutlined,
  CopyOutlined,
  DownloadOutlined,
  InfoCircleOutlined,
  ReloadOutlined,
  SearchOutlined,
  WarningOutlined,
} from '@ant-design/icons';

import { keys } from '@/api/queryKeys';
import { fetchNftConntrack, fetchNftDiagnostics, fetchNftInspect } from '@/api/nftForward';
import type { ConntrackEntry, NftForwardRuleView } from '@/schemas/nftForward';
import { ClipboardManager, SizeFormatter } from '@/utils';

export function NftConntrackTab({
  active,
  rules,
}: {
  active: boolean;
  rules: NftForwardRuleView[];
}) {
  const { t } = useTranslation();
  const [ruleId, setRuleId] = useState(0);
  const [keyword, setKeyword] = useState('');

  const conntrackQuery = useQuery({
    queryKey: keys.nftForward.conntrack(ruleId),
    queryFn: () => fetchNftConntrack(ruleId),
    enabled: active,
    refetchInterval: active ? 5000 : false,
  });

  const filtered = useMemo(() => {
    const items = conntrackQuery.data ?? [];
    const q = keyword.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.clientAddr.toLowerCase().includes(q) ||
        item.targetAddr.toLowerCase().includes(q) ||
        item.ruleName.toLowerCase().includes(q) ||
        String(item.listenPort).includes(q),
    );
  }, [conntrackQuery.data, keyword]);

  const ruleOptions = useMemo(
    () => [
      { value: 0, label: t('pages.nftForward.conntrackTab.allRules') },
      ...rules.map((r) => ({ value: r.id, label: `#${r.id} ${r.name} (${r.listenPort})` })),
    ],
    [rules, t],
  );

  const columns: TableColumnsType<ConntrackEntry> = [
    {
      title: t('pages.nftForward.columns.name'),
      dataIndex: 'ruleName',
      key: 'ruleName',
      render: (name: string, row) => (
        <Tag color="geekblue">
          #{row.ruleId} {name || '-'}
        </Tag>
      ),
    },
    {
      title: t('protocol'),
      dataIndex: 'protocol',
      key: 'protocol',
      width: 110,
      render: (proto: string, row) => (
        <Space size={4}>
          <Tag color={proto === 'tcp' ? 'blue' : 'purple'}>{proto.toUpperCase()}</Tag>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {row.family}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: t('pages.nftForward.conntrackTab.client'),
      key: 'client',
      render: (_v, row) => (
        <Typography.Text code>{`${row.clientAddr}:${row.clientPort}`}</Typography.Text>
      ),
    },
    {
      title: t('pages.nftForward.conntrackTab.listen'),
      key: 'listen',
      render: (_v, row) => (
        <Typography.Text code>{`${row.listenAddr}:${row.listenPort}`}</Typography.Text>
      ),
    },
    {
      title: t('pages.nftForward.conntrackTab.target'),
      key: 'target',
      render: (_v, row) => (
        <Typography.Text code>{`${row.targetAddr}:${row.targetPort}`}</Typography.Text>
      ),
    },
    {
      title: t('pages.nftForward.conntrackTab.state'),
      key: 'state',
      width: 160,
      render: (_v, row) => (
        <Space size={4}>
          {row.state && <Tag color="processing">{row.state}</Tag>}
          <Typography.Text type="secondary">{row.timeoutSec}s</Typography.Text>
        </Space>
      ),
    },
    {
      title: t('pages.nftForward.conntrackTab.traffic'),
      key: 'traffic',
      width: 200,
      render: (_v, row) => (
        <Space size={8}>
          <span>
            <ArrowUpOutlined aria-hidden /> {SizeFormatter.sizeFormat(row.upBytes)}
          </span>
          <span>
            <ArrowDownOutlined aria-hidden /> {SizeFormatter.sizeFormat(row.downBytes)}
          </span>
        </Space>
      ),
    },
  ];

  return (
    <Card
      size="small"
      title={
        <div role="search" className="nft-toolbar-search">
          <Select
            value={ruleId}
            onChange={setRuleId}
            options={ruleOptions}
            aria-label={t('pages.nftForward.conntrackTab.filterByRule')}
            style={{ minWidth: 220 }}
          />
          <Input
            allowClear
            prefix={<SearchOutlined aria-hidden />}
            placeholder={t('pages.nftForward.filters.searchPlaceholder')}
            aria-label={t('search')}
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            style={{ maxWidth: 280 }}
          />
        </div>
      }
      extra={
        <Button
          htmlType="button"
          icon={<ReloadOutlined aria-hidden />}
          loading={conntrackQuery.isFetching}
          onClick={() => void conntrackQuery.refetch()}
        >
          {t('refresh')}
        </Button>
      }
    >
      <div
        role="region"
        aria-label={t('pages.nftForward.tabs.conntrack')}
        className="nft-table-region"
      >
        <Table<ConntrackEntry>
          dataSource={filtered}
          columns={columns}
          rowKey={(r) =>
            `${r.ruleId}-${r.protocol}-${r.clientAddr}-${r.clientPort}-${r.targetAddr}-${r.targetPort}`
          }
          size="small"
          loading={conntrackQuery.isFetching}
          pagination={{ pageSize: 25, hideOnSinglePage: true }}
          scroll={{ x: 'max-content' }}
          locale={{
            emptyText: (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description={t('pages.nftForward.conntrackTab.empty')}
              />
            ),
          }}
        />
      </div>
    </Card>
  );
}

export function NftInspectorTab({
  active,
  tableName,
  onCopied,
  onDownloadScript,
}: {
  active: boolean;
  tableName: string;
  onCopied: () => void;
  onDownloadScript: (script: string) => void;
}) {
  const { t } = useTranslation();

  const inspectQuery = useQuery({
    queryKey: keys.nftForward.inspect(),
    queryFn: fetchNftInspect,
    enabled: active,
  });

  const diagQuery = useQuery({
    queryKey: keys.nftForward.diagnostics(),
    queryFn: fetchNftDiagnostics,
    enabled: active,
  });

  const inspect = inspectQuery.data;
  const diag = diagQuery.data;

  async function copyText(raw: string) {
    if (!raw) return;
    const ok = await ClipboardManager.copyText(raw);
    if (ok) onCopied();
  }

  return (
    <Row gutter={[16, 16]}>
      <Col span={24}>
        <Card
          size="small"
          title={t('pages.nftForward.inspectorTab.diagnosticsTitle')}
          extra={
            <Button
              htmlType="button"
              size="small"
              icon={<ReloadOutlined aria-hidden />}
              loading={diagQuery.isFetching || inspectQuery.isFetching}
              onClick={() => {
                void diagQuery.refetch();
                void inspectQuery.refetch();
              }}
            >
              {t('refresh')}
            </Button>
          }
        >
          <Row gutter={[12, 12]}>
            {(diag?.checks ?? []).map((chk) => {
              const color =
                chk.status === 'ok'
                  ? 'success'
                  : chk.status === 'error'
                    ? 'error'
                    : chk.status === 'warning'
                      ? 'warning'
                      : 'processing';
              const icon =
                chk.status === 'ok' ? (
                  <CheckCircleOutlined aria-hidden />
                ) : chk.status === 'error' || chk.status === 'warning' ? (
                  <WarningOutlined aria-hidden />
                ) : (
                  <InfoCircleOutlined aria-hidden />
                );
              return (
                <Col xs={24} md={12} xl={8} key={chk.key}>
                  <div className="nft-diag-item">
                    <div className="nft-diag-head">
                      <Tag icon={icon} color={color}>
                        {chk.title}
                      </Tag>
                    </div>
                    <div className="nft-diag-detail">{chk.detail}</div>
                    {chk.suggestion && <div className="nft-diag-suggestion">{chk.suggestion}</div>}
                  </div>
                </Col>
              );
            })}
          </Row>

          {inspect && inspect.tables.length > 0 && (
            <div style={{ marginTop: 14 }}>
              <Typography.Text strong style={{ marginInlineEnd: 8 }}>
                {t('pages.nftForward.inspectorTab.otherTables')}:
              </Typography.Text>
              <Space wrap size={[6, 6]}>
                {inspect.tables.map((tbl) => (
                  <Tag
                    key={`${tbl.family}-${tbl.name}`}
                    color={tbl.managed ? 'geekblue' : 'default'}
                  >
                    {tbl.family} {tbl.name} ·{' '}
                    {tbl.managed
                      ? t('pages.nftForward.inspectorTab.managedTag')
                      : t('pages.nftForward.inspectorTab.externalTag')}
                  </Tag>
                ))}
              </Space>
            </div>
          )}
        </Card>
      </Col>

      <Col xs={24} lg={12}>
        <Card
          size="small"
          title={
            <Space>
              <span>{t('pages.nftForward.inspectorTab.compiledTitle')}</span>
              {inspect && (
                <Tag color={inspect.checkOk ? 'success' : 'error'}>
                  {inspect.checkOk
                    ? t('pages.nftForward.inspectorTab.syntaxValid')
                    : t('pages.nftForward.inspectorTab.syntaxInvalid')}
                </Tag>
              )}
            </Space>
          }
          extra={
            <Space size={6}>
              <Button
                htmlType="button"
                size="small"
                icon={<CopyOutlined aria-hidden />}
                onClick={() => void copyText(inspect?.compiledScript ?? '')}
              >
                {t('copy')}
              </Button>
              <Button
                htmlType="button"
                size="small"
                icon={<DownloadOutlined aria-hidden />}
                onClick={() => onDownloadScript(inspect?.compiledScript ?? '')}
              >
                {t('pages.nftForward.actions.downloadNft')}
              </Button>
            </Space>
          }
        >
          {inspect?.checkError && (
            <Alert type="error" showIcon title={inspect.checkError} style={{ marginBottom: 10 }} />
          )}
          {inspect?.warnings.map((w) => (
            <Alert key={w} type="warning" showIcon title={w} style={{ marginBottom: 8 }} />
          ))}
          <pre className="nft-code-block">{inspect?.compiledScript || ''}</pre>
        </Card>
      </Col>

      <Col xs={24} lg={12}>
        <Card
          size="small"
          title={`${t('pages.nftForward.inspectorTab.liveKernelTitle')} (inet ${tableName})`}
          extra={
            <Button
              htmlType="button"
              size="small"
              icon={<CopyOutlined aria-hidden />}
              disabled={!inspect?.liveKernelRuleset}
              onClick={() => void copyText(inspect?.liveKernelRuleset ?? '')}
            >
              {t('copy')}
            </Button>
          }
        >
          <pre className="nft-code-block">
            {inspect?.liveKernelRuleset || t('pages.nftForward.inspectorTab.emptyLiveTable')}
          </pre>
        </Card>
      </Col>
    </Row>
  );
}
